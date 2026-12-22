import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { initTopologyCanvas } from "../src/dom/topology_canvas";
import { initTopologySvgAndInspector } from "../src/dom/topology_inspector";
import type { ModalController, StudioGraph, StudioRuntime } from "../src/dom/types";

interface CanvasCallLog {
  fillTexts: string[];
  lineToCount: number;
  quadraticCurveToCount: number;
  bezierCurveToCount: number;
  arcRadii: number[];
  fillRectHeights: number[];
}

function createMockCtx(log: CanvasCallLog): CanvasRenderingContext2D {
  const stub = {
    fillStyle: "",
    strokeStyle: "",
    lineWidth: 1,
    globalAlpha: 1,
    font: "",
    textAlign: "left",
    textBaseline: "top",
    lineDashOffset: 0,
    setTransform: () => {},
    fillRect: (_x: number, _y: number, _w: number, h: number) => {
      log.fillRectHeights.push(h);
    },
    strokeRect: () => {},
    clearRect: () => {},
    save: () => {},
    restore: () => {},
    translate: () => {},
    scale: () => {},
    beginPath: () => {},
    closePath: () => {},
    moveTo: () => {},
    lineTo: () => {
      log.lineToCount += 1;
    },
    quadraticCurveTo: () => {
      log.quadraticCurveToCount += 1;
    },
    bezierCurveTo: () => {
      log.bezierCurveToCount += 1;
    },
    arc: (_x: number, _y: number, r: number) => {
      log.arcRadii.push(r);
    },
    roundRect: () => {},
    fill: () => {},
    stroke: () => {},
    setLineDash: () => {},
    measureText: (txt: string) => ({ width: txt.length * 6.5 }),
    fillText: (txt: string) => {
      log.fillTexts.push(String(txt));
    },
  };
  return stub as unknown as CanvasRenderingContext2D;
}

function resetLog(log: CanvasCallLog): void {
  log.fillTexts.length = 0;
  log.lineToCount = 0;
  log.quadraticCurveToCount = 0;
  log.bezierCurveToCount = 0;
  log.arcRadii.length = 0;
  log.fillRectHeights.length = 0;
}

function makeSampleGraph(layoutMode = "organic_clustered", extraLeaves = 4): StudioGraph {
  const nodes: NonNullable<StudioGraph["nodes"]> = [
    {
      id: "core-1",
      label: "core-1",
      kind: "device",
      role: "router",
      platform: "cisco_xr",
      tier: 1,
      tier_label: "Core",
      cluster_id: "c1",
      x: 100,
      y: 120,
      metadata: { interfaces: "12" },
    },
    {
      id: "core-2",
      label: "core-2",
      kind: "device",
      role: "router",
      platform: "cisco_xr",
      tier: 1,
      tier_label: "Core",
      cluster_id: "c1",
      x: 140,
      y: 220,
      metadata: { interfaces: "12" },
    },
    {
      id: "dist-1",
      label: "dist-1",
      kind: "device",
      role: "switch",
      platform: "arista_eos",
      tier: 2,
      tier_label: "Distribution",
      cluster_id: "c2",
      x: 420,
      y: 180,
      metadata: { interfaces: "24" },
    },
  ];
  const edges: NonNullable<StudioGraph["edges"]> = [
    {
      id: "e-core-dist",
      source: "core-1",
      target: "dist-1",
      protocol: "bgp",
      status: "up",
      label: "BGP AS65001",
    },
    {
      id: "e-core-core",
      source: "core-1",
      target: "core-2",
      protocol: "bgp",
      status: "up",
      label: "iBGP Core",
    },
    {
      id: "e-core2-dist",
      source: "core-2",
      target: "dist-1",
      protocol: "bgp",
      status: "up",
      label: "BGP AS65002",
    },
  ];
  for (let i = 0; i < extraLeaves; i++) {
    const id = `leaf-${i + 1}`;
    nodes.push({
      id,
      label: id,
      kind: "device",
      role: "switch",
      platform: "cisco_ios",
      tier: 4,
      tier_label: "Access",
      cluster_id: "c2",
      x: 520 + i * 30,
      y: 320 + i * 10,
      metadata: { interfaces: "48" },
    });
    edges.push({
      id: `e-dist-${id}`,
      source: "dist-1",
      target: id,
      protocol: "ospf",
      status: "up",
      label: `OSPF Area0 #${i + 1}`,
    });
  }
  return {
    layout_mode: layoutMode,
    lens: "l3_routing",
    nodes,
    edges,
    clusters: [
      {
        id: "c1",
        label: "Core Pod",
        cx: 100,
        cy: 120,
        radius: 60,
        member_ids: ["core-1", "core-2"],
        hull: [
          [50, 70],
          [150, 70],
          [150, 170],
          [50, 170],
        ],
      },
      {
        id: "c2",
        label: "Access Pod",
        cx: 500,
        cy: 260,
        radius: 90,
        member_ids: ["dist-1", ...Array.from({ length: extraLeaves }, (_, i) => `leaf-${i + 1}`)],
        hull: [
          [400, 150],
          [660, 150],
          [660, 380],
          [400, 380],
        ],
      },
    ],
    stats: {
      visible_nodes: nodes.length,
      visible_edges: edges.length,
      folded_cohorts: 0,
      snowflake_count: 0,
    },
  };
}

function makeLargeFleetGraph(count = 140): StudioGraph {
  const nodes: NonNullable<StudioGraph["nodes"]> = [];
  const edges: NonNullable<StudioGraph["edges"]> = [];
  for (let i = 0; i < count; i++) {
    nodes.push({
      id: `dev-${i}`,
      label: `dev-${i}`,
      kind: "device",
      role: i === 0 ? "router" : "switch",
      platform: "arista_eos",
      tier: i === 0 ? 1 : 4,
      x: (i % 20) * 140,
      y: Math.floor(i / 20) * 140,
    });
    if (i > 0) {
      edges.push({
        id: `e-0-${i}`,
        source: "dev-0",
        target: `dev-${i}`,
        protocol: "bgp",
        status: "up",
        label: `BGP-${i}`,
      });
    }
  }
  return {
    layout_mode: "organic_clustered",
    lens: "l3_routing",
    nodes,
    edges,
    clusters: [],
    stats: {
      visible_nodes: nodes.length,
      visible_edges: edges.length,
      folded_cohorts: 0,
      snowflake_count: 0,
    },
  };
}

function buildToolbarDom(options: {
  includeSvg: boolean;
  initialMode: "svg" | "canvas";
  graph: StudioGraph;
}): void {
  const { includeSvg, initialMode, graph } = options;
  const svgHtml = includeSvg
    ? `<svg class="viz-svg" viewBox="0 0 800 560" width="800" height="560">
        <rect class="viz-bg" width="800" height="560" />
        <g id="viz-viewport" transform="translate(0,0) scale(1)">
          ${(graph.edges ?? [])
            .map(
              (e) => `<g class="viz-edge" data-edge-id="${e.id}">
                <path class="viz-edge-path" d="M 100 120 L 420 180" />
                <g class="viz-edge-pill-group viz-edge-detail-label">
                  <text class="viz-edge-label">${e.label ?? ""}</text>
                </g>
              </g>`,
            )
            .join("")}
          ${(graph.nodes ?? [])
            .map(
              (n) => `<g class="viz-node" data-node-id="${n.id}">
                <rect class="viz-node-card" width="180" height="54" />
                <text class="viz-node-title">${n.label ?? n.id}</text>
                <text class="viz-node-sub">${n.role ?? ""}</text>
                <text class="viz-detail-only viz-node-meta">${n.platform ?? ""}</text>
              </g>`,
            )
            .join("")}
        </g>
        <g id="viz-hover-overlay"></g>
      </svg>`
    : "";

  document.body.innerHTML = `
    <span id="viz-stats-pill"></span>
    <div class="proto-filter-bar">
      <button type="button" class="proto-chip" data-proto-toggle="bgp">BGP</button>
      <button type="button" class="proto-chip" data-proto-toggle="ospf">OSPF</button>
    </div>
    <div id="viz-stage" class="canvas-stage" data-render-mode="${initialMode}" data-node-count="${(graph.nodes ?? []).length}">
      <div class="canvas-toolbar" data-testid="canvas-toolbar">
        <button type="button" id="viz-renderer-toggle" data-testid="renderer-toggle">${initialMode === "canvas" ? "Canvas (60fps)" : "SVG / Canvas"}</button>
        <button type="button" id="viz-density-toggle" data-testid="density-toggle">Detailed</button>
        <button type="button" id="viz-labels-toggle" data-testid="labels-toggle">Labels: Auto</button>
        <label class="pill">β<input type="range" id="viz-bundle-beta" data-testid="bundle-beta-slider" min="0" max="1" step="0.02" value="0.78" /><span id="viz-bundle-beta-val">0.78</span></label>
        <button type="button" id="viz-physics-toggle" data-testid="physics-pin-toggle">Physics: Pinned</button>
        <button type="button" id="viz-leaf-fans-toggle" data-testid="condense-leaf-fans-toggle">Condense Leaf Fans</button>
        <button type="button" id="viz-zoom-out">−</button>
        <span id="viz-zoom-pct">100%</span>
        <button type="button" id="viz-zoom-in">+</button>
        <button type="button" id="viz-fit">Fit</button>
        <button type="button" id="viz-reset">Reset</button>
      </div>
      <div id="viz-svg-host" style="display:${initialMode === "canvas" ? "none" : "block"};">${svgHtml}</div>
      <canvas id="viz-canvas" class="viz-canvas" style="display:${initialMode === "canvas" ? "block" : "none"};"></canvas>
    </div>
    <div id="studio-inspector" class="inspector-drawer">
      <div id="inspector-title"></div>
      <div id="inspector-sub"></div>
      <div id="inspector-body"></div>
      <button type="button" id="inspector-close">Close</button>
    </div>
  `;

  const stage = document.getElementById("viz-stage");
  if (stage) {
    stage.getBoundingClientRect = () =>
      ({
        width: 800,
        height: 560,
        top: 0,
        left: 0,
        right: 800,
        bottom: 560,
        x: 0,
        y: 0,
        toJSON: () => ({}),
      }) as DOMRect;
  }
}

function makeRuntime(graph: StudioGraph): StudioRuntime {
  return {
    meta: { snapshot: "snap-1", lens: "l3_routing", tab: "topology" },
    graph,
    catalog: [],
    traceData: null,
    initialDeviceModel: null,
    deviceModelCache: new Map(),
    relationshipsCache: new Map(),
    snapApi: (p: string) => `/api/v1/snapshots/snap-1${p}`,
    topoHref: (x?: string) => `/?snapshot=snap-1&tab=topology${x ? `&${x}` : ""}`,
    fetchDeviceModel: async () => null,
    fetchRelationships: async () => [],
  };
}

const dummyModals: ModalController = {
  modelModal: null,
  modelModalTitle: null,
  modelModalSub: null,
  modelModalBody: null,
  closeModelModal: () => {},
  closeDrillModal: () => {},
  openDrillDown: () => {},
};

let rafQueue: Array<{ id: number; cb: FrameRequestCallback }> = [];
let nextRafId = 1;
const origRaf = globalThis.requestAnimationFrame;
const origCaf = globalThis.cancelAnimationFrame;
const origFetch = globalThis.fetch;

function flushRafFrames(maxRounds = 1): void {
  for (let r = 0; r < maxRounds; r++) {
    const batch = rafQueue.splice(0, rafQueue.length);
    if (!batch.length) break;
    for (const item of batch) {
      item.cb(performance.now());
    }
  }
}

function mountToolbar(options: {
  includeSvg: boolean;
  initialMode: "svg" | "canvas";
  graph: StudioGraph;
}): { log: CanvasCallLog; runtime: StudioRuntime } {
  const log: CanvasCallLog = {
    fillTexts: [],
    lineToCount: 0,
    quadraticCurveToCount: 0,
    bezierCurveToCount: 0,
    arcRadii: [],
    fillRectHeights: [],
  };
  buildToolbarDom(options);
  const canvas = document.getElementById("viz-canvas") as HTMLCanvasElement;
  const mockCtx = createMockCtx(log);
  canvas.getContext = (() => mockCtx) as unknown as typeof canvas.getContext;

  const runtime = makeRuntime(options.graph);
  const inspector = initTopologySvgAndInspector(runtime, dummyModals);
  initTopologyCanvas(runtime, inspector);
  flushRafFrames(2);
  return { log, runtime };
}

beforeEach(() => {
  localStorage.clear();
  rafQueue = [];
  nextRafId = 1;
  globalThis.requestAnimationFrame = ((cb: FrameRequestCallback) => {
    const id = nextRafId++;
    rafQueue.push({ id, cb });
    return id;
  }) as typeof requestAnimationFrame;
  globalThis.cancelAnimationFrame = ((id: number) => {
    rafQueue = rafQueue.filter((item) => item.id !== id);
  }) as typeof cancelAnimationFrame;
});

afterEach(() => {
  document.body.innerHTML = "";
  localStorage.clear();
  globalThis.requestAnimationFrame = origRaf;
  globalThis.cancelAnimationFrame = origCaf;
  globalThis.fetch = origFetch;
});

describe("Topology Canvas floating toolbar — all 10 controls", () => {
  test("1. SVG / Canvas toggle switches renderers cleanly and disables with feedback on large Canvas-only fleets", () => {
    // 1a. Small topology with inline SVG: toggles SVG <-> Canvas
    const graph = makeSampleGraph("organic_clustered");
    mountToolbar({ includeSvg: true, initialMode: "svg", graph });
    const stage = document.getElementById("viz-stage") as HTMLElement;
    const toggleBtn = document.getElementById("viz-renderer-toggle") as HTMLButtonElement;
    const canvasEl = document.getElementById("viz-canvas") as HTMLCanvasElement;
    const svgHost = document.getElementById("viz-svg-host") as HTMLElement;

    expect(stage.dataset.renderMode).toBe("svg");
    expect(toggleBtn.disabled).toBe(false);
    expect(toggleBtn.textContent).toBe("SVG / Canvas");
    expect(canvasEl.style.display).toBe("none");
    expect(svgHost.style.display).toBe("block");

    toggleBtn.click();
    flushRafFrames(1);
    expect(stage.dataset.renderMode).toBe("canvas");
    expect(toggleBtn.textContent).toBe("Canvas (60fps)");
    expect(toggleBtn.getAttribute("aria-pressed")).toBe("true");
    expect(canvasEl.style.display).toBe("block");
    expect(svgHost.style.display).toBe("none");

    toggleBtn.click();
    expect(stage.dataset.renderMode).toBe("svg");
    expect(toggleBtn.textContent).toBe("SVG / Canvas");
    expect(toggleBtn.getAttribute("aria-pressed")).toBe("false");
    expect(canvasEl.style.display).toBe("none");
    expect(svgHost.style.display).toBe("block");

    // 1b. Large fleet (N > 120) without inline SVG: clearly disabled Canvas Only indicator
    const largeGraph = makeLargeFleetGraph(140);
    mountToolbar({ includeSvg: false, initialMode: "canvas", graph: largeGraph });
    const largeBtn = document.getElementById("viz-renderer-toggle") as HTMLButtonElement;
    expect(largeBtn.disabled).toBe(true);
    expect(largeBtn.getAttribute("aria-disabled")).toBe("true");
    expect(largeBtn.textContent).toBe("Canvas Only (N > 120)");
    expect(largeBtn.title).toContain("N > 120");
  });

  test("2. Detailed / Compact density toggle updates button, stage class, Canvas2D rendering, and SVG detail elements", () => {
    const graph = makeSampleGraph("hierarchical");
    const { log } = mountToolbar({ includeSvg: true, initialMode: "canvas", graph });
    const stage = document.getElementById("viz-stage") as HTMLElement;
    const densityBtn = document.getElementById("viz-density-toggle") as HTMLButtonElement;

    expect(densityBtn.textContent).toBe("Detailed");
    expect(stage.classList.contains("is-compact")).toBe(false);
    expect(log.fillRectHeights).toContain(58); // Detailed 58px card height

    resetLog(log);
    densityBtn.click();
    flushRafFrames(1);
    expect(densityBtn.textContent).toBe("Compact");
    expect(densityBtn.getAttribute("aria-pressed")).toBe("true");
    expect(stage.classList.contains("is-compact")).toBe(true);
    expect(localStorage.getItem("hc-studio-density")).toBe("compact");
    expect(log.fillRectHeights).toContain(32); // Compact 32px card height
    expect(log.fillRectHeights).not.toContain(58);

    // SVG detail elements also hidden when compact
    const detailEl = document.querySelector(".viz-detail-only") as SVGElement;
    const subEl = document.querySelector(".viz-node-sub") as SVGElement;
    expect(detailEl.style.display).toBe("none");
    expect(subEl.style.display).toBe("none");

    // Toggle back to Detailed
    resetLog(log);
    densityBtn.click();
    flushRafFrames(1);
    expect(densityBtn.textContent).toBe("Detailed");
    expect(stage.classList.contains("is-compact")).toBe(false);
    expect(detailEl.style.display).toBe("");
    expect(log.fillRectHeights).toContain(58);
  });

  test("3. Labels cycle button cycles Auto -> On -> Off and controls Canvas2D (even at 28% zoom) and SVG labels", () => {
    const graph = makeLargeFleetGraph(140);
    const { log } = mountToolbar({ includeSvg: false, initialMode: "canvas", graph });
    const labelsBtn = document.getElementById("viz-labels-toggle") as HTMLButtonElement;
    const zoomOutBtn = document.getElementById("viz-zoom-out") as HTMLButtonElement;

    // Zoom out deeply (below 38% semantic-zoom threshold)
    for (let i = 0; i < 6; i++) zoomOutBtn.click();
    resetLog(log);
    flushRafFrames(1);
    expect(labelsBtn.textContent).toBe("Labels: Auto");

    // Auto -> On: forces node and edge labels even when zoomed out
    resetLog(log);
    labelsBtn.click();
    flushRafFrames(1);
    expect(labelsBtn.textContent).toBe("Labels: On");
    expect(localStorage.getItem("hc-studio-labels")).toBe("on");
    expect(log.fillTexts.some((t) => t.startsWith("dev-"))).toBe(true);
    expect(log.fillTexts.some((t) => t.startsWith("BGP-"))).toBe(true);

    // On -> Off: suppresses all node and edge labels
    resetLog(log);
    labelsBtn.click();
    flushRafFrames(1);
    expect(labelsBtn.textContent).toBe("Labels: Off");
    expect(localStorage.getItem("hc-studio-labels")).toBe("off");
    expect(log.fillTexts.some((t) => t.startsWith("dev-"))).toBe(false);
    expect(log.fillTexts.some((t) => t.startsWith("BGP-"))).toBe(false);

    // Off -> Auto
    labelsBtn.click();
    expect(labelsBtn.textContent).toBe("Labels: Auto");
    expect(localStorage.getItem("hc-studio-labels")).toBe("auto");

    // Verify SVG mode label visibility as well
    const smallGraph = makeSampleGraph("organic_clustered");
    mountToolbar({ includeSvg: true, initialMode: "svg", graph: smallGraph });
    const svgLabelsBtn = document.getElementById("viz-labels-toggle") as HTMLButtonElement;
    const svgEl = document.querySelector("svg.viz-svg") as SVGSVGElement;
    const nodeTitle = svgEl.querySelector(".viz-node-title") as SVGElement;
    const edgeLbl = svgEl.querySelector(".viz-edge-label") as SVGElement;

    svgLabelsBtn.click(); // Auto -> On
    expect(svgLabelsBtn.textContent).toBe("Labels: On");
    expect(svgEl.classList.contains("is-zoom-declutter")).toBe(false);
    expect(edgeLbl.style.opacity).toBe("1");

    svgLabelsBtn.click(); // On -> Off
    expect(svgLabelsBtn.textContent).toBe("Labels: Off");
    expect(svgEl.classList.contains("is-zoom-declutter")).toBe(true);
    expect(nodeTitle.style.display).toBe("none");
    expect(edgeLbl.style.display).toBe("none");
  });

  test("4. Beta slider updates readout, interpolates Canvas2D straight <-> bundled curves, and updates SVG edge paths", () => {
    const graph = makeSampleGraph("organic_clustered");
    const { log } = mountToolbar({ includeSvg: true, initialMode: "canvas", graph });
    const slider = document.getElementById("viz-bundle-beta") as HTMLInputElement;
    const readout = document.getElementById("viz-bundle-beta-val") as HTMLElement;
    const svgPath = document.querySelector(".viz-edge-path") as SVGPathElement;

    // Set beta = 0 -> straight lines (lineTo for every edge in Canvas2D, L command in SVG)
    resetLog(log);
    slider.value = "0";
    slider.dispatchEvent(new Event("input"));
    flushRafFrames(1);
    const hullQuadCount = log.quadraticCurveToCount;
    expect(readout.textContent).toBe("0.00");
    expect(log.lineToCount).toBe((graph.edges ?? []).length);
    expect(log.bezierCurveToCount).toBe(0);
    expect(svgPath.getAttribute("d")).toContain(" L ");

    // Set beta = 0.85 -> bundled curves (bezierCurveTo / extra quadraticCurveTo in Canvas2D, C/Q in SVG)
    resetLog(log);
    slider.value = "0.85";
    slider.dispatchEvent(new Event("input"));
    flushRafFrames(1);
    expect(readout.textContent).toBe("0.85");
    expect(log.lineToCount).toBe(0);
    expect(log.bezierCurveToCount).toBeGreaterThan(0);
    expect(log.quadraticCurveToCount).toBeGreaterThan(hullQuadCount);
    const curvedD = svgPath.getAttribute("d") || "";
    expect(curvedD.includes(" C ") || curvedD.includes(" Q ")).toBe(true);
  });

  test("5. Physics: Pinned / Live toggles aria-pressed, runs bounded RAF simulation updating positions, and stops cleanly", () => {
    const graph = makeSampleGraph("organic_clustered");
    mountToolbar({ includeSvg: false, initialMode: "canvas", graph });
    const physicsBtn = document.getElementById("viz-physics-toggle") as HTMLButtonElement;
    const firstNode = graph.nodes?.[0];
    expect(firstNode).toBeDefined();
    const startX = firstNode?.x ?? 0;
    const startY = firstNode?.y ?? 0;

    expect(physicsBtn.textContent).toBe("Physics: Pinned");
    expect(physicsBtn.getAttribute("aria-pressed")).toBe("false");

    // Enable Physics: Live -> simulation ticks move unpinned nodes
    physicsBtn.click();
    expect(physicsBtn.textContent).toBe("Physics: Live");
    expect(physicsBtn.getAttribute("aria-pressed")).toBe("true");
    flushRafFrames(5);

    const movedDist = Math.hypot((firstNode?.x ?? 0) - startX, (firstNode?.y ?? 0) - startY);
    expect(movedDist).toBeGreaterThan(0.5);

    // Toggle back to Pinned -> stops simulation loop cleanly
    physicsBtn.click();
    expect(physicsBtn.textContent).toBe("Physics: Pinned");
    expect(physicsBtn.getAttribute("aria-pressed")).toBe("false");
    const pinnedX = firstNode?.x ?? 0;
    const pinnedY = firstNode?.y ?? 0;
    flushRafFrames(5);
    expect(firstNode?.x).toBe(pinnedX);
    expect(firstNode?.y).toBe(pinnedY);
  });

  test("6. Condense Leaf Fans collapses degree-1 leaf fans in Canvas2D and SVG and expands back on toggle", () => {
    const graph = makeSampleGraph("organic_clustered", 4);
    const { log } = mountToolbar({ includeSvg: true, initialMode: "canvas", graph });
    const stage = document.getElementById("viz-stage") as HTMLElement;
    const leafBtn = document.getElementById("viz-leaf-fans-toggle") as HTMLButtonElement;

    expect(leafBtn.textContent).toBe("Condense Leaf Fans");
    expect(stage.dataset.condensedLeaves).toBe("0");

    resetLog(log);
    leafBtn.click();
    flushRafFrames(1);
    expect(leafBtn.getAttribute("aria-pressed")).toBe("true");
    expect(leafBtn.textContent).toBe("Leaf Fans: Condensed (4)");
    expect(stage.dataset.condensedLeaves).toBe("4");
    expect(log.fillTexts).toContain("×4");
    // SVG leaf nodes hidden and satellite badge inserted
    const svgLeaf = document.querySelector('.viz-node[data-node-id="leaf-1"]') as SVGElement;
    expect(svgLeaf.style.display).toBe("none");
    expect(document.querySelectorAll(".viz-leaf-fan-badge").length).toBe(1);

    // Toggle off -> expands leaves back
    resetLog(log);
    leafBtn.click();
    flushRafFrames(1);
    expect(leafBtn.getAttribute("aria-pressed")).toBe("false");
    expect(leafBtn.textContent).toBe("Condense Leaf Fans");
    expect(stage.dataset.condensedLeaves).toBe("0");
    expect(svgLeaf.style.display).toBe("");
    expect(document.querySelectorAll(".viz-leaf-fan-badge").length).toBe(0);
  });

  test("7-10. Zoom Out (-), readout (%), Zoom In (+), Fit, and Reset work in BOTH Canvas2D and SVG modes", () => {
    const graph = makeSampleGraph("organic_clustered");
    mountToolbar({ includeSvg: true, initialMode: "canvas", graph });
    const zoomOut = document.getElementById("viz-zoom-out") as HTMLButtonElement;
    const zoomIn = document.getElementById("viz-zoom-in") as HTMLButtonElement;
    const zoomPct = document.getElementById("viz-zoom-pct") as HTMLElement;
    const fitBtn = document.getElementById("viz-fit") as HTMLButtonElement;
    const resetBtn = document.getElementById("viz-reset") as HTMLButtonElement;
    const physicsBtn = document.getElementById("viz-physics-toggle") as HTMLButtonElement;
    const toggleBtn = document.getElementById("viz-renderer-toggle") as HTMLButtonElement;

    const parsePct = (): number =>
      Number.parseInt((zoomPct.textContent || "0").replace("%", ""), 10);

    // Canvas mode: +, -, Fit
    const initialCanvasPct = parsePct();
    zoomIn.click();
    flushRafFrames(1);
    const afterIn = parsePct();
    expect(afterIn).toBeGreaterThan(initialCanvasPct);

    zoomOut.click();
    zoomOut.click();
    flushRafFrames(1);
    const afterOut = parsePct();
    expect(afterOut).toBeLessThan(afterIn);

    fitBtn.click();
    flushRafFrames(1);
    expect(parsePct()).toBe(initialCanvasPct);

    // Canvas mode Reset: stops physics, restores node coords, clears protocol chips, fits view
    const origX = graph.nodes?.[0]?.x ?? 0;
    physicsBtn.click();
    flushRafFrames(4);
    const protoChip = document.querySelector('[data-proto-toggle="bgp"]') as HTMLElement;
    protoChip.classList.add("is-off");
    zoomIn.click();
    resetBtn.click();
    flushRafFrames(1);
    expect(physicsBtn.textContent).toBe("Physics: Pinned");
    expect(graph.nodes?.[0]?.x).toBe(origX);
    expect(protoChip.classList.contains("is-off")).toBe(false);
    expect(parsePct()).toBe(initialCanvasPct);

    // Switch to SVG mode: +, -, Fit, Reset update SVG transform & readout without Canvas interference
    toggleBtn.click();
    const viewport = document.querySelector("#viz-viewport") as SVGGElement;
    const initialSvgPct = parsePct();
    const initialTransform = viewport.getAttribute("transform");

    zoomIn.click();
    expect(parsePct()).toBeGreaterThan(initialSvgPct);
    expect(viewport.getAttribute("transform")).not.toBe(initialTransform);

    zoomOut.click();
    zoomOut.click();
    expect(parsePct()).toBeLessThan(initialSvgPct);

    fitBtn.click();
    expect(parsePct()).toBe(initialSvgPct);

    zoomIn.click();
    resetBtn.click();
    expect(parsePct()).toBe(initialSvgPct);
  });

  test("Toolbar event listeners survive swapGraphAjax without duplication", async () => {
    const graph1 = makeSampleGraph("organic_clustered", 3);
    const graph2 = makeSampleGraph("hierarchical", 5);
    mountToolbar({ includeSvg: false, initialMode: "canvas", graph: graph1 });

    globalThis.fetch = (async () =>
      new Response(JSON.stringify(graph2), {
        status: 200,
        headers: { "content-type": "application/json" },
      })) as unknown as typeof fetch;

    const swapFn = window.__hcSwapGraphAjax;
    expect(typeof swapFn).toBe("function");
    const ok = await swapFn?.(new URLSearchParams("snapshot=snap-1&lens=l2_switching"), false);
    expect(ok).toBe(true);
    flushRafFrames(5);

    // All toolbar controls still respond cleanly once (not duplicated, not lost)
    const densityBtn = document.getElementById("viz-density-toggle") as HTMLButtonElement;
    densityBtn.click();
    expect(densityBtn.textContent).toBe("Compact");

    const labelsBtn = document.getElementById("viz-labels-toggle") as HTMLButtonElement;
    labelsBtn.click();
    expect(labelsBtn.textContent).toBe("Labels: On");

    const leafBtn = document.getElementById("viz-leaf-fans-toggle") as HTMLButtonElement;
    leafBtn.click();
    expect(leafBtn.textContent).toBe("Leaf Fans: Condensed (5)");

    const zoomPct = document.getElementById("viz-zoom-pct") as HTMLElement;
    const before = Number.parseInt((zoomPct.textContent || "0").replace("%", ""), 10);
    (document.getElementById("viz-zoom-in") as HTMLButtonElement).click();
    const after = Number.parseInt((zoomPct.textContent || "0").replace("%", ""), 10);
    expect(after).toBeGreaterThan(before);
  });
});
