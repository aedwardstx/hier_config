import { beforeEach, describe, expect, test } from "bun:test";
import {
  formatPageSummary,
  initAssertionsPagination,
  initPagination,
  paginateSlice,
} from "../src/flow/pagination";

function buildBarHtml(key: string, includeFilter: boolean): string {
  const filterHtml = includeFilter
    ? `<input type="search" data-paginate-filter="${key}" value=""/>`
    : "";
  return (
    `<div class="paginate-bar" data-paginate-bar="${key}">` +
    `<span data-paginate-summary="${key}"></span>` +
    `${filterHtml}` +
    `<select data-paginate-size="${key}">` +
    `<option value="50">50</option>` +
    `<option value="100" selected="selected">100</option>` +
    `<option value="250">250</option>` +
    `</select>` +
    `<button type="button" data-paginate-prev="${key}">Prev</button>` +
    `<button type="button" data-paginate-next="${key}">Next</button>` +
    `</div>`
  );
}

describe("pagination helpers", () => {
  test("paginateSlice handles 524 items across pages 1..6 and clamps bounds", () => {
    const items = Array.from({ length: 524 }, (_, i) => i + 1);

    const p1 = paginateSlice(items, 1, 100);
    expect(p1.startIndex).toBe(1);
    expect(p1.endIndex).toBe(100);
    expect(p1.totalPages).toBe(6);
    expect(p1.items.length).toBe(100);
    expect(p1.items[0]).toBe(1);
    expect(p1.items[99]).toBe(100);
    expect(formatPageSummary(p1)).toBe("Showing 1–100 of 524 · Page 1/6");

    const p6 = paginateSlice(items, 6, 100);
    expect(p6.startIndex).toBe(501);
    expect(p6.endIndex).toBe(524);
    expect(p6.items.length).toBe(24);
    expect(p6.items[0]).toBe(501);
    expect(p6.items[23]).toBe(524);
    expect(formatPageSummary(p6)).toBe("Showing 501–524 of 524 · Page 6/6");

    // Out-of-bounds page clamps cleanly
    expect(paginateSlice(items, 99, 100).page).toBe(6);
    expect(paginateSlice(items, 0, 100).page).toBe(1);

    // Empty list
    const empty = paginateSlice([], 1, 100);
    expect(empty.total).toBe(0);
    expect(formatPageSummary(empty)).toBe("Showing 0 of 0 · Page 1/1");
  });
});

describe("DOM pagination", () => {
  beforeEach(() => {
    document.body.innerHTML = "";
  });

  test("524-item structured-items pagination visits every item with zero missing items and filter resets to page 1", () => {
    const findings = Array.from({ length: 524 }, (_, i) => ({
      device: `edge-${String(i + 1).padStart(4, "0")}`,
      issue: i === 523 ? "special-last-finding" : "spof-uplink",
      severity: "high",
    }));

    document.body.innerHTML =
      `<div data-paginate-container="health-resiliency"></div>` +
      buildBarHtml("health-resiliency", true) +
      `<script type="application/json" data-paginate-source="health-resiliency" data-paginate-kind="structured-items">${JSON.stringify(findings)}</script>`;

    initPagination(document);

    const container = document.querySelector<HTMLElement>(
      '[data-paginate-container="health-resiliency"]',
    );
    const summary = document.querySelector<HTMLElement>(
      '[data-paginate-summary="health-resiliency"]',
    );
    const prev = document.querySelector<HTMLButtonElement>(
      '[data-paginate-prev="health-resiliency"]',
    );
    const next = document.querySelector<HTMLButtonElement>(
      '[data-paginate-next="health-resiliency"]',
    );
    const sizeSel = document.querySelector<HTMLSelectElement>(
      '[data-paginate-size="health-resiliency"]',
    );
    const filter = document.querySelector<HTMLInputElement>(
      '[data-paginate-filter="health-resiliency"]',
    );

    expect(summary?.textContent).toBe("Showing 1–100 of 524 · Page 1/6");
    expect(prev?.disabled).toBe(true);
    expect(next?.disabled).toBe(false);

    // Navigate through all 6 pages and verify zero missing items
    const seenDevices = new Set<string>();
    const collectVisible = () => {
      container?.querySelectorAll(".sv-item-head strong").forEach((el) => {
        if (el.textContent) seenDevices.add(el.textContent);
      });
    };

    // Trigger page 2 then back to page 1 so container renders page 1 from JSON as well
    next?.click();
    expect(summary?.textContent).toBe("Showing 101–200 of 524 · Page 2/6");
    prev?.click();
    expect(summary?.textContent).toBe("Showing 1–100 of 524 · Page 1/6");
    collectVisible();

    for (let p = 2; p <= 6; p += 1) {
      next?.click();
      collectVisible();
    }
    expect(summary?.textContent).toBe("Showing 501–524 of 524 · Page 6/6");
    expect(next?.disabled).toBe(true);
    expect(seenDevices.size).toBe(524);
    expect(seenDevices.has("edge-0001")).toBe(true);
    expect(seenDevices.has("edge-0524")).toBe(true);

    // Filter resets from page 6 back to page 1 and finds item #524
    if (filter) {
      filter.value = "special-last-finding";
      filter.dispatchEvent(new Event("input"));
    }
    expect(summary?.textContent).toBe("Showing 1–1 of 1 · Page 1/1");
    expect(container?.textContent).toContain("edge-0524");

    // Clear filter and switch page size to 250 -> resets to page 1 (1..250)
    if (filter) {
      filter.value = "";
      filter.dispatchEvent(new Event("input"));
    }
    if (sizeSel) {
      sizeSel.value = "250";
      sizeSel.dispatchEvent(new Event("change"));
    }
    expect(summary?.textContent).toBe("Showing 1–250 of 524 · Page 1/3");
    expect(container?.querySelectorAll(".sv-item").length).toBe(250);
  });

  test("500-row Workbench table pagination exposes rows 251-500 and filters across all rows", () => {
    const rows = Array.from({ length: 500 }, (_, i) => [
      `rtr-${String(i + 1).padStart(4, "0")}`,
      i === 498 ? "198.51.100.49/32" : `10.0.${Math.floor(i / 256)}.${i % 256}/32`,
      i % 2 === 0 ? "compatible" : "incompatible",
    ]);
    const payload = { columns: ["node", "prefix", "status"], rows };

    document.body.innerHTML =
      `<input type="text" data-paginate-filter="workbench-table" value=""/>` +
      `<table id="workbench-table"><tbody data-paginate-container="workbench-table"></tbody></table>` +
      buildBarHtml("workbench-table", false) +
      `<script type="application/json" data-paginate-source="workbench-table" data-paginate-kind="table">${JSON.stringify(payload)}</script>`;

    initPagination(document);

    const tbody = document.querySelector<HTMLElement>(
      '[data-paginate-container="workbench-table"]',
    );
    const summary = document.querySelector<HTMLElement>(
      '[data-paginate-summary="workbench-table"]',
    );
    const next = document.querySelector<HTMLButtonElement>(
      '[data-paginate-next="workbench-table"]',
    );
    const filter = document.querySelector<HTMLInputElement>(
      '[data-paginate-filter="workbench-table"]',
    );

    expect(summary?.textContent).toBe("Showing 1–100 of 500 · Page 1/5");

    // Advance to page 5 (rows 401-500, well past old 250 cutoff)
    for (let i = 0; i < 4; i += 1) next?.click();
    expect(summary?.textContent).toBe("Showing 401–500 of 500 · Page 5/5");
    expect(tbody?.querySelectorAll("tr").length).toBe(100);
    expect(tbody?.textContent).toContain("rtr-0500");
    expect(tbody?.querySelectorAll('button[data-drill-kind="device"]').length).toBe(100);

    // Filter from page 5 finds row 499 and resets to page 1
    if (filter) {
      filter.value = "198.51.100.49";
      filter.dispatchEvent(new Event("input"));
    }
    expect(summary?.textContent).toBe("Showing 1–1 of 1 · Page 1/1");
    expect(tbody?.querySelectorAll("tr").length).toBe(1);
    expect(tbody?.textContent).toContain("rtr-0499");
  });

  test("Assertions list pagination (>100 rows) paginates at 100 and respects category/tag/search filters", async () => {
    const rowsHtml = Array.from({ length: 245 }, (_, i) => {
      const cat = i < 120 ? "routing" : "security";
      const tag = i % 3 === 0 ? "bgp" : "acl";
      const passed = i % 5 !== 0;
      const name = `check-${String(i + 1).padStart(3, "0")}`;
      return `<div class="assertion-row" data-assert-cat="${cat}" data-assert-tags="${tag}" data-assert-passed="${passed}" data-assert-search="${name} ${cat} ${tag}">${name}</div>`;
    }).join("");

    document.body.innerHTML =
      `<div id="assertions-view">` +
      `<input type="search" id="assertions-search-input" value=""/>` +
      `<button type="button" class="active" data-assert-filter="all">All</button>` +
      `<button type="button" data-assert-filter="routing">Routing</button>` +
      `<button type="button" data-assert-tag="bgp">BGP</button>` +
      `<div id="assertions-list">${rowsHtml}</div>` +
      `</div>`;

    initAssertionsPagination(document);

    const visibleRows = () =>
      Array.from(document.querySelectorAll<HTMLElement>(".assertion-row")).filter(
        (el) => el.style.display !== "none",
      );
    const summary = document.querySelector<HTMLElement>(
      '[data-paginate-summary="assertions-list"]',
    );
    const next = document.querySelector<HTMLButtonElement>(
      '[data-paginate-next="assertions-list"]',
    );

    expect(summary?.textContent).toBe("Showing 1–100 of 245 · Page 1/3");
    expect(visibleRows().length).toBe(100);
    expect(visibleRows()[0]?.textContent).toBe("check-001");

    // Page 2 -> 101..200, Page 3 -> 201..245
    next?.click();
    expect(summary?.textContent).toBe("Showing 101–200 of 245 · Page 2/3");
    expect(visibleRows()[0]?.textContent).toBe("check-101");

    next?.click();
    expect(summary?.textContent).toBe("Showing 201–245 of 245 · Page 3/3");
    expect(visibleRows().length).toBe(45);
    expect(visibleRows()[44]?.textContent).toBe("check-245");

    // Switch category filter to "routing" (120 rows) -> resets to page 1 (1..100 of 120)
    const allBtn = document.querySelector('[data-assert-filter="all"]');
    const routingBtn = document.querySelector<HTMLButtonElement>('[data-assert-filter="routing"]');
    allBtn?.classList.remove("active");
    routingBtn?.classList.add("active");
    routingBtn?.click();
    await Promise.resolve();

    expect(summary?.textContent).toBe("Showing 1–100 of 120 · Page 1/2");
    expect(visibleRows().length).toBe(100);

    // Apply search filter -> resets to page 1 and narrows within active category
    const search = document.getElementById("assertions-search-input") as HTMLInputElement;
    search.value = "check-115";
    search.dispatchEvent(new Event("input"));
    await Promise.resolve();

    expect(summary?.textContent).toBe("Showing 1–1 of 1 · Page 1/1");
    expect(visibleRows().length).toBe(1);
    expect(visibleRows()[0]?.textContent).toBe("check-115");
  });

  test("Assertions list <= 100 items hides pagination bar", () => {
    const rowsHtml = Array.from(
      { length: 25 },
      (_, i) =>
        `<div class="assertion-row" data-assert-cat="routing" data-assert-tags="bgp" data-assert-passed="true" data-assert-search="r-${i}">r-${i}</div>`,
    ).join("");
    document.body.innerHTML = `<div id="assertions-view"><div id="assertions-list">${rowsHtml}</div></div>`;

    initAssertionsPagination(document);

    const bar = document.querySelector<HTMLElement>('[data-paginate-bar="assertions-list"]');
    expect(bar?.style.display).toBe("none");
  });
});
