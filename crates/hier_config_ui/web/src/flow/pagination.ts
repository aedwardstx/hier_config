/**
 * Reusable client-side pagination (~100 items per page) for Studio Web UI:
 * - Fleet Health Dashboard (Cohorts, Snowflakes, Resiliency, Control-Plane, Unknowns)
 * - Workbench AnswerTable (JSON-backed >100 rows with live full-dataset filter)
 * - Assertions Checklist (DOM-backed >100 rows respecting category/tag/search filters)
 */

import { escHtml as esc } from "./assertion_rule";

export const DEFAULT_PAGE_SIZE = 100;
export const PAGE_SIZE_OPTIONS = [50, 100, 250] as const;
const MAX_COHORT_MEMBERS_INLINE = 20;

export interface PageSlice<T> {
  items: T[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
  startIndex: number;
  endIndex: number;
}

export function formatCount(n: number): string {
  return Math.max(0, Math.floor(n)).toLocaleString("en-US");
}

export function paginateSlice<T>(
  items: readonly T[],
  page: number,
  pageSize: number = DEFAULT_PAGE_SIZE,
): PageSlice<T> {
  const safeSize = Math.max(1, Math.floor(pageSize) || DEFAULT_PAGE_SIZE);
  const total = items.length;
  const totalPages = Math.max(1, Math.ceil(total / safeSize));
  const clampedPage = Math.max(1, Math.min(totalPages, Math.floor(page) || 1));
  if (total === 0) {
    return {
      items: [],
      total: 0,
      page: 1,
      pageSize: safeSize,
      totalPages: 1,
      startIndex: 0,
      endIndex: 0,
    };
  }
  const offset = (clampedPage - 1) * safeSize;
  const sliced = items.slice(offset, offset + safeSize);
  return {
    items: sliced,
    total,
    page: clampedPage,
    pageSize: safeSize,
    totalPages,
    startIndex: offset + 1,
    endIndex: offset + sliced.length,
  };
}

export function formatPageSummary(
  slice: Pick<PageSlice<unknown>, "total" | "page" | "totalPages" | "startIndex" | "endIndex">,
): string {
  if (slice.total === 0) {
    return "Showing 0 of 0 · Page 1/1";
  }
  return `Showing ${formatCount(slice.startIndex)}–${formatCount(slice.endIndex)} of ${formatCount(slice.total)} · Page ${formatCount(slice.page)}/${formatCount(slice.totalPages)}`;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function isPrimitive(v: unknown): boolean {
  return (
    v === null ||
    v === undefined ||
    typeof v === "string" ||
    typeof v === "number" ||
    typeof v === "boolean"
  );
}

function humanizeKey(k: string): string {
  return k.replace(/_/g, " ");
}

function formatRedactedHtml(raw: string): string {
  if (raw.includes("<REDACTED>")) {
    return `${esc(raw.replaceAll("<REDACTED>", ""))}<span class="secret-badge">🔒 REDACTED</span>`;
  }
  return esc(raw);
}

function verdictPillClass(verdict: string): string {
  switch (verdict.toLowerCase()) {
    case "unverifiable":
    case "down":
    case "deny":
    case "dropped":
    case "incompatible":
    case "no_route":
      return "pill pill-err";
    case "conditional":
    case "degraded":
    case "blocked":
    case "half_open":
      return "pill pill-warn";
    case "proven":
    case "up":
    case "permit":
    case "accepted":
    case "unique_match":
    case "compatible":
      return "pill pill-ok";
    default:
      return "pill";
  }
}

const VERDICT_TOKENS = new Set([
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
]);

const DEVICE_COLUMNS = new Set(["node", "device", "hostname", "local_node", "remote_node"]);

const PRIMARY_KEYS = [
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
] as const;

function renderStructuredValueHtml(val: unknown, depth: number): string {
  if (depth >= 5) {
    if (Array.isArray(val)) return `<span class="pill mono">${val.length} item(s)</span>`;
    if (isPlainObject(val)) {
      return `<span class="pill mono">${Object.keys(val).length} field(s)</span>`;
    }
    return formatRedactedHtml(String(val ?? ""));
  }
  if (val === null || val === undefined) return `<span class="muted">—</span>`;
  if (typeof val === "boolean") {
    return val ? `<span class="pill pill-ok">true</span>` : `<span class="pill">false</span>`;
  }
  if (typeof val === "number") return `<span class="mono">${val}</span>`;
  if (typeof val === "string") {
    return val ? formatRedactedHtml(val) : `<span class="muted">—</span>`;
  }
  if (Array.isArray(val)) {
    if (val.length === 0) return `<span class="muted">—</span>`;
    if (val.every(isPrimitive)) {
      return `<div class="sv-chips">${val
        .map((item) => `<span class="pill mono">${formatRedactedHtml(String(item ?? ""))}</span>`)
        .join("")}</div>`;
    }
    return `<div class="sv-list">${val
      .map((item) =>
        isPlainObject(item)
          ? renderStructuredObjectItemHtml(item, depth + 1)
          : `<div class="sv-item">${renderStructuredValueHtml(item, depth + 1)}</div>`,
      )
      .join("")}</div>`;
  }
  if (isPlainObject(val)) {
    const entries = Object.entries(val).filter(([, v]) => v !== null && v !== undefined);
    if (entries.length === 0) return `<span class="muted">—</span>`;
    return `<div class="sv-kv">${entries
      .map(
        ([k, v]) =>
          `<span class="kv-key">${esc(humanizeKey(k))}</span><span class="kv-val">${renderStructuredValueHtml(v, depth + 1)}</span>`,
      )
      .join("")}</div>`;
  }
  return formatRedactedHtml(String(val));
}

function renderStructuredObjectItemHtml(obj: Record<string, unknown>, depth: number): string {
  let primaryKey: string | null = null;
  let primaryVal: string | null = null;
  for (const k of PRIMARY_KEYS) {
    const v = obj[k];
    if (typeof v === "string" && v.length > 0) {
      primaryKey = k;
      primaryVal = v;
      break;
    }
    if (typeof v === "number") {
      primaryKey = k;
      primaryVal = String(v);
      break;
    }
  }
  const sourceLine =
    typeof obj.source_line === "string" && obj.source_line.trim() ? obj.source_line : null;

  let headPills = "";
  let nested = "";
  for (const [k, v] of Object.entries(obj)) {
    if (k === primaryKey || k === "source_line" || v === null || v === undefined) continue;
    if (primaryVal !== null && isPrimitive(v)) {
      const txt = String(v);
      if (txt) {
        headPills += `<span class="pill mono">${esc(humanizeKey(k))}: ${formatRedactedHtml(txt)}</span>`;
      }
    } else {
      nested += `<span class="kv-key">${esc(humanizeKey(k))}</span><span class="kv-val">${renderStructuredValueHtml(v, depth + 1)}</span>`;
    }
  }

  let html = `<div class="sv-item">`;
  if (primaryVal !== null) {
    html += `<div class="sv-item-head"><span class="mono"><strong>${formatRedactedHtml(primaryVal)}</strong></span>${headPills}</div>`;
  }
  if (nested) html += `<div class="sv-kv">${nested}</div>`;
  if (sourceLine) {
    html += `<div class="sv-source-line mono">${formatRedactedHtml(sourceLine)}</div>`;
  }
  html += `</div>`;
  return html;
}

function renderCohortCardHtml(raw: unknown): string {
  const c = isPlainObject(raw) ? raw : {};
  const cid = typeof c.cohort_id === "string" && c.cohort_id ? c.cohort_id : "cohort";
  const canon = typeof c.canonical_site === "string" && c.canonical_site ? c.canonical_site : cid;
  const members = Array.isArray(c.members)
    ? c.members.filter((m): m is string => typeof m === "string")
    : [];
  const count =
    typeof c.member_count === "number" && Number.isFinite(c.member_count)
      ? Math.max(0, Math.floor(c.member_count))
      : members.length;
  const shown = Math.min(members.length, MAX_COHORT_MEMBERS_INLINE);
  const hiddenInPayload = Math.max(0, members.length - shown);
  const unhydratedRemaining = Math.max(0, count - members.length);

  const inlinePills = members
    .slice(0, shown)
    .map((m) => `<span class="pill mono">${esc(m)}</span>`)
    .join("");
  const moreDetails =
    hiddenInPayload > 0
      ? `<details style="display:inline-block;"><summary class="pill muted mono" style="cursor:pointer;">+${hiddenInPayload} more</summary><div style="display:flex;flex-wrap:wrap;gap:5px;margin-top:5px;">${members
          .slice(shown)
          .map((m) => `<span class="pill mono">${esc(m)}</span>`)
          .join("")}</div></details>`
      : "";
  const unhydratedPill =
    unhydratedRemaining > 0
      ? `<span class="pill muted mono">+${unhydratedRemaining} more in inventory</span>`
      : "";

  return (
    `<div class="cohort-card">` +
    `<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">` +
    `<strong class="mono">${esc(canon)} (${esc(cid)})</strong>` +
    `<span class="pill pill-accent mono">×${count}</span></div>` +
    `<div style="display:flex;flex-wrap:wrap;gap:5px;align-items:center;">${inlinePills}${moreDetails}${unhydratedPill}</div>` +
    `</div>`
  );
}

function renderSnowflakeCardHtml(raw: unknown): string {
  const sf = isPlainObject(raw) ? raw : {};
  const site = typeof sf.site === "string" && sf.site ? sf.site : "unknown";
  const missing = Array.isArray(sf.missing_features)
    ? sf.missing_features.filter((m): m is string => typeof m === "string")
    : [];
  const extra = Array.isArray(sf.extra_features)
    ? sf.extra_features.filter((e): e is string => typeof e === "string")
    : [];
  const diffs =
    missing.map((m) => `<div style="color:var(--err);">- ${esc(m)}</div>`).join("") +
    extra.map((e) => `<div style="color:var(--ok);">+ ${esc(e)}</div>`).join("");
  return (
    `<div class="cohort-card is-snowflake">` +
    `<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">` +
    `<strong class="mono">❄ ${esc(site)}</strong>` +
    `<span class="pill pill-warn">Snowflake</span></div>` +
    `<div class="mono" style="font-size:11.5px;">${diffs}</div>` +
    `</div>`
  );
}

function renderSampleNodesCellHtml(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  const idx = trimmed.indexOf(" (+");
  const nodesPart = idx >= 0 ? trimmed.slice(0, idx) : trimmed;
  const suffix = idx >= 0 ? trimmed.slice(idx).trim() : "";
  const chips = nodesPart
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .map(
      (node) =>
        `<button type="button" class="pill mono drill-chip" data-drill-kind="device" data-drill-name="${esc(node)}">${esc(node)}</button> `,
    )
    .join("");
  return (
    chips + (suffix ? `<span class="muted" style="font-size:11.5px;">${esc(suffix)}</span>` : "")
  );
}

function renderTableRowHtml(columnsLower: readonly string[], row: unknown): string {
  const vals = Array.isArray(row) ? row : [];
  const cells = vals
    .map((val, ci) => {
      const colLower = columnsLower[ci] ?? "";
      if (typeof val === "string") {
        const lower = val.toLowerCase();
        if (VERDICT_TOKENS.has(lower)) {
          return `<td><span class="${verdictPillClass(lower)}">${esc(val)}</span></td>`;
        }
        if (DEVICE_COLUMNS.has(colLower) && val) {
          return `<td class="mono"><button type="button" class="pill mono drill-chip" data-drill-kind="device" data-drill-name="${esc(val)}">${esc(val)}</button></td>`;
        }
        if ((colLower === "samplenodes" || colLower === "sample_nodes") && val) {
          return `<td class="mono">${renderSampleNodesCellHtml(val)}</td>`;
        }
        return `<td class="mono">${esc(val)}</td>`;
      }
      return `<td>${renderStructuredValueHtml(val, 0)}</td>`;
    })
    .join("");
  return `<tr>${cells}</tr>`;
}

function itemSearchText(item: unknown): string {
  if (typeof item === "string") return item.toLowerCase();
  try {
    return JSON.stringify(item).toLowerCase();
  } catch {
    return String(item ?? "").toLowerCase();
  }
}

function createPaginationBarElement(key: string, includeFilter: boolean): HTMLDivElement {
  const bar = document.createElement("div");
  bar.className = "paginate-bar";
  bar.setAttribute("data-paginate-bar", key);
  bar.setAttribute("data-testid", `paginate-bar-${key}`);
  bar.setAttribute(
    "style",
    "display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-top:10px;padding-top:8px;border-top:1px solid var(--border);font-size:12px;",
  );
  const filterHtml = includeFilter
    ? `<input type="search" data-paginate-filter="${esc(key)}" placeholder="Quick filter..." aria-label="Filter items" style="width:180px;font-size:12px;padding:3px 8px;"/>`
    : "";
  bar.innerHTML =
    `<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">` +
    `<span class="muted mono" data-paginate-summary="${esc(key)}">Showing 0 of 0 · Page 1/1</span>` +
    `${filterHtml}</div>` +
    `<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">` +
    `<label class="muted" style="font-size:11.5px;display:flex;align-items:center;gap:4px;">Per page ` +
    `<select data-paginate-size="${esc(key)}" aria-label="Items per page" style="font-size:12px;padding:2px 6px;">` +
    `<option value="50">50</option><option value="100" selected="selected">100</option><option value="250">250</option>` +
    `</select></label>` +
    `<button type="button" class="btn btn-ghost btn-sm" data-paginate-prev="${esc(key)}" disabled="disabled">← Prev</button>` +
    `<button type="button" class="btn btn-ghost btn-sm" data-paginate-next="${esc(key)}">Next →</button>` +
    `</div>`;
  return bar;
}

function updateBarControls(
  bar: HTMLElement,
  key: string,
  slice: Pick<PageSlice<unknown>, "total" | "page" | "totalPages" | "startIndex" | "endIndex">,
): void {
  const summaryEl = bar.querySelector(`[data-paginate-summary="${key}"]`);
  if (summaryEl) summaryEl.textContent = formatPageSummary(slice);
  const prevBtn = bar.querySelector<HTMLButtonElement>(`[data-paginate-prev="${key}"]`);
  const nextBtn = bar.querySelector<HTMLButtonElement>(`[data-paginate-next="${key}"]`);
  if (prevBtn) prevBtn.disabled = slice.page <= 1;
  if (nextBtn) nextBtn.disabled = slice.page >= slice.totalPages;
}

function bindJsonPaginatedSource(root: Document | HTMLElement, scriptEl: HTMLScriptElement): void {
  const key = scriptEl.getAttribute("data-paginate-source") || "";
  const kind = scriptEl.getAttribute("data-paginate-kind") || "structured-items";
  if (!key) return;
  const container = root.querySelector<HTMLElement>(`[data-paginate-container="${key}"]`);
  const bar = root.querySelector<HTMLElement>(`[data-paginate-bar="${key}"]`);
  if (!(container && bar)) return;
  if (bar.getAttribute("data-paginate-bound") === "true") return;
  bar.setAttribute("data-paginate-bound", "true");

  let parsed: unknown;
  try {
    parsed = JSON.parse(scriptEl.textContent || "[]");
  } catch {
    return;
  }

  let columnsLower: string[] = [];
  let allItems: unknown[] = [];
  if (kind === "table" && isPlainObject(parsed)) {
    const cols = Array.isArray(parsed.columns)
      ? parsed.columns.map((c) => String(c ?? "").toLowerCase())
      : [];
    columnsLower = cols;
    allItems = Array.isArray(parsed.rows) ? parsed.rows : [];
  } else if (Array.isArray(parsed)) {
    allItems = parsed;
  } else {
    return;
  }

  const searchIndex = allItems.map(itemSearchText);
  let page = 1;
  let pageSize = DEFAULT_PAGE_SIZE;
  let filterQuery = "";

  const sizeSel = bar.querySelector<HTMLSelectElement>(`[data-paginate-size="${key}"]`);
  const prevBtn = bar.querySelector<HTMLButtonElement>(`[data-paginate-prev="${key}"]`);
  const nextBtn = bar.querySelector<HTMLButtonElement>(`[data-paginate-next="${key}"]`);
  const filterInput = root.querySelector<HTMLInputElement>(`[data-paginate-filter="${key}"]`);

  if (sizeSel) {
    const initialSize = Number(sizeSel.value);
    if (Number.isFinite(initialSize) && initialSize > 0) pageSize = initialSize;
  }

  const renderPage = () => {
    const q = filterQuery.trim().toLowerCase();
    const matched = q
      ? allItems.filter((_, idx) => (searchIndex[idx] ?? "").includes(q))
      : allItems;
    const slice = paginateSlice(matched, page, pageSize);
    page = slice.page;

    if (slice.items.length === 0) {
      if (kind === "table") {
        const colSpan = Math.max(1, columnsLower.length);
        container.innerHTML = `<tr><td colspan="${colSpan}" class="muted" style="text-align:center;padding:12px;">No matching rows.</td></tr>`;
      } else {
        container.innerHTML = `<div class="muted" style="font-size:12px;padding:8px 0;">No matching items.</div>`;
      }
    } else if (kind === "cohorts") {
      container.innerHTML = slice.items.map(renderCohortCardHtml).join("");
    } else if (kind === "snowflakes") {
      container.innerHTML = slice.items.map(renderSnowflakeCardHtml).join("");
    } else if (kind === "table") {
      container.innerHTML = slice.items
        .map((row) => renderTableRowHtml(columnsLower, row))
        .join("");
    } else {
      container.innerHTML = `<div class="sv-list">${slice.items
        .map((item) =>
          isPlainObject(item)
            ? renderStructuredObjectItemHtml(item, 0)
            : `<div class="sv-item">${renderStructuredValueHtml(item, 1)}</div>`,
        )
        .join("")}</div>`;
    }

    updateBarControls(bar, key, slice);
  };

  prevBtn?.addEventListener("click", () => {
    if (page > 1) {
      page -= 1;
      renderPage();
    }
  });
  nextBtn?.addEventListener("click", () => {
    page += 1;
    renderPage();
  });
  sizeSel?.addEventListener("change", () => {
    const nextSize = Number(sizeSel.value);
    if (Number.isFinite(nextSize) && nextSize > 0) {
      pageSize = nextSize;
      page = 1;
      renderPage();
    }
  });
  filterInput?.addEventListener("input", () => {
    filterQuery = filterInput.value;
    page = 1;
    renderPage();
  });

  // Synchronize initial button states and summary text with parsed dataset
  updateBarControls(bar, key, paginateSlice(allItems, page, pageSize));
}

export function initAssertionsPagination(root: Document | HTMLElement = document): void {
  const view =
    root instanceof Document
      ? root.getElementById("assertions-view")
      : root.querySelector<HTMLElement>("#assertions-view");
  const listEl =
    root instanceof Document
      ? root.getElementById("assertions-list")
      : root.querySelector<HTMLElement>("#assertions-list");
  if (!(view && listEl)) return;
  if (listEl.getAttribute("data-paginate-bound") === "true") return;
  listEl.setAttribute("data-paginate-bound", "true");

  const KEY = "assertions-list";
  let page = 1;
  let pageSize = DEFAULT_PAGE_SIZE;

  let bar = view.querySelector<HTMLElement>(`[data-paginate-bar="${KEY}"]`);
  if (!bar) {
    bar = createPaginationBarElement(KEY, false);
    listEl.insertAdjacentElement("afterend", bar);
  }
  const barEl = bar;

  const sizeSel = barEl.querySelector<HTMLSelectElement>(`[data-paginate-size="${KEY}"]`);
  const prevBtn = barEl.querySelector<HTMLButtonElement>(`[data-paginate-prev="${KEY}"]`);
  const nextBtn = barEl.querySelector<HTMLButtonElement>(`[data-paginate-next="${KEY}"]`);
  const searchInput =
    root instanceof Document
      ? (root.getElementById("assertions-search-input") as HTMLInputElement | null)
      : root.querySelector<HTMLInputElement>("#assertions-search-input");

  const applyPage = () => {
    const allRows = Array.from(listEl.querySelectorAll<HTMLElement>(".assertion-row"));
    const activeF =
      view.querySelector("[data-assert-filter].active")?.getAttribute("data-assert-filter") ||
      "all";
    const activeT = (
      view.querySelector("[data-assert-tag].active")?.getAttribute("data-assert-tag") || ""
    ).toLowerCase();
    const q = (searchInput?.value || "").trim().toLowerCase();

    const matched: HTMLElement[] = [];
    for (const r of allRows) {
      const cat = (r.getAttribute("data-assert-cat") || "").toLowerCase();
      const tags = (r.getAttribute("data-assert-tags") || "")
        .toLowerCase()
        .split(",")
        .filter(Boolean);
      const passed = r.getAttribute("data-assert-passed") === "true";
      const blob = (r.getAttribute("data-assert-search") || r.textContent || "").toLowerCase();
      const show =
        (activeF === "all" || (activeF === "failed" ? !passed : cat === activeF)) &&
        (!activeT || tags.includes(activeT) || cat === activeT) &&
        (!q || blob.includes(q));
      if (show) {
        matched.push(r);
      } else {
        r.style.display = "none";
      }
    }

    if (allRows.length <= DEFAULT_PAGE_SIZE) {
      barEl.style.display = "none";
      for (const r of matched) r.style.display = "";
      return;
    }

    barEl.style.display = "flex";
    const slice = paginateSlice(matched, page, pageSize);
    page = slice.page;
    const visibleSet = new Set(slice.items);
    for (const r of matched) {
      r.style.display = visibleSet.has(r) ? "" : "none";
    }
    updateBarControls(barEl, KEY, slice);
  };

  prevBtn?.addEventListener("click", () => {
    if (page > 1) {
      page -= 1;
      applyPage();
    }
  });
  nextBtn?.addEventListener("click", () => {
    page += 1;
    applyPage();
  });
  sizeSel?.addEventListener("change", () => {
    const nextSize = Number(sizeSel.value);
    if (Number.isFinite(nextSize) && nextSize > 0) {
      pageSize = nextSize;
      page = 1;
      applyPage();
    }
  });

  const scheduleResetAndApply = () => {
    queueMicrotask(() => {
      page = 1;
      applyPage();
    });
  };

  view.addEventListener("click", (ev) => {
    const target = ev.target as HTMLElement | null;
    if (!target) return;
    if (
      target.closest("[data-assert-filter]") ||
      target.closest("[data-assert-tag]") ||
      target.closest("[data-assert-tag-chip]")
    ) {
      scheduleResetAndApply();
    }
  });
  searchInput?.addEventListener("input", scheduleResetAndApply);

  if (typeof MutationObserver !== "undefined") {
    const observer = new MutationObserver(() => {
      page = 1;
      applyPage();
    });
    observer.observe(listEl, { childList: true });
  }

  applyPage();
}

export function initPagination(root: Document | HTMLElement = document): void {
  root
    .querySelectorAll<HTMLScriptElement>('script[type="application/json"][data-paginate-source]')
    .forEach((scriptEl) => {
      bindJsonPaginatedSource(root, scriptEl);
    });
  initAssertionsPagination(root);
}
