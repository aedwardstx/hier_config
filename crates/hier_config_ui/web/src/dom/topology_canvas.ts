import { GraphBuffer, NodeFlag } from "../canvas/graph_store";
import {
  $,
  $$,
  type InspectorController,
  type LabelsMode,
  type LeafFanGroup,
  onClick,
  type Point2D,
  type RectBox,
  type ResolvedEdge,
  readStore,
  type StudioCluster,
  type StudioEdge,
  type StudioGraph,
  type StudioNode,
  type StudioRuntime,
  writeStore,
} from "./types";

const parseLabelsMode = (raw: string | null): LabelsMode => {
  if (raw === "on" || raw === "all") return "on";
  if (raw === "off") return "off";
  return "auto";
};

export function initTopologyCanvas(runtime: StudioRuntime, inspector: InspectorController): void {
  const { meta, graph } = runtime;
  const { stage, svg } = inspector;
  const canvasEl = $("viz-canvas");
  const svgHost = $("viz-svg-host");
  const toggleBtn = $("viz-renderer-toggle");
  if (!(stage && canvasEl instanceof HTMLCanvasElement && graph && Array.isArray(graph.nodes)))
    return;
  if (stage.dataset.topoCanvasBound === "true") return;
  stage.dataset.topoCanvasBound = "true";

  const ctx = canvasEl.getContext("2d");
  if (!ctx) return;

  let currentGraph: StudioGraph = graph;
  let canvasActive = stage.dataset.renderMode === "canvas" || !svg;
  let cTx = 0;
  let cTy = 0;
  let cScale = 1;
  let cCompact = readStore("hc-studio-density") === "compact";
  let labelsMode: LabelsMode = parseLabelsMode(readStore("hc-studio-labels"));
  const betaSlider = $("viz-bundle-beta");
  let bundleBeta =
    betaSlider instanceof HTMLInputElement && Number.isFinite(Number(betaSlider.value))
      ? Number(betaSlider.value)
      : 0.78;
  let physicsLive = false;
  let physicsRafId: number | null = null;
  let physicsTicks = 0;
  const MAX_PHYSICS_TICKS = 180;
  let condenseLeafFans = false;
  let hoveredNodeId: string | null = null;
  let hoveredEdgeId: string | null = null;
  let hoveredClusterId: string | null = null;
  let rafPending = false;
  let dashOffset = 0;
  const hiddenProtos = new Set<string>();
  const collapsedClusters = new Set<string>();
  const expandedFanKeys = new Set<string>();

  const NODE_W = 192;
  const NODE_H = 58;
  const DEFAULT_CLUSTER_COLOR = {
    fill: "rgba(56,189,248,0.06)",
    stroke: "rgba(56,189,248,0.28)",
    pill: "#38bdf8",
  } as const;
  const CLUSTER_COLORS = [
    DEFAULT_CLUSTER_COLOR,
    { fill: "rgba(52,211,153,0.06)", stroke: "rgba(52,211,153,0.28)", pill: "#34d399" },
    { fill: "rgba(167,139,250,0.06)", stroke: "rgba(167,139,250,0.28)", pill: "#a78bfa" },
    { fill: "rgba(251,146,60,0.06)", stroke: "rgba(251,146,60,0.28)", pill: "#fb923c" },
    { fill: "rgba(244,114,182,0.06)", stroke: "rgba(244,114,182,0.28)", pill: "#f472b6" },
    { fill: "rgba(45,212,191,0.06)", stroke: "rgba(45,212,191,0.28)", pill: "#2dd4bf" },
  ];

  const isOrganic = (): boolean =>
    Boolean(
      currentGraph &&
        (currentGraph.layout_mode === "organic_clustered" ||
          currentGraph.layout_mode === "radial_hub_spoke"),
    );

  const nodeMap = new Map<string, StudioNode>();
  const adjMap = new Map<string, Set<string>>();
  const clusterMap = new Map<string, StudioCluster>();
  const clusterHeaderBoxes = new Map<string, RectBox>();
  const pinnedNodePositions = new Map<string, { x: number; y: number }>();
  const originalNodePositions = new Map<string, { x: number; y: number }>();
  let currentSnapshotId = meta?.snapshot || "";
  let currentLayoutMode = currentGraph.layout_mode || "";
  let graphBuffer: GraphBuffer = new GraphBuffer(currentGraph);
  let resolvedEdges: ResolvedEdge[] = [];
  let leafFanGroups = new Map<string, LeafFanGroup>();
  let hiddenByLeafFan = new Set<string>();

  const orient2d = (a: Point2D, b: Point2D, c: Point2D): number =>
    (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0]);
  const computeHullPadded = (pts: Point2D[], pad: number): Point2D[] => {
    if (!pts.length) return [];
    const exp: Point2D[] = [];
    for (const [px, py] of pts) {
      for (let k = 0; k < 8; k++) {
        const ang = (k * Math.PI * 2) / 8;
        exp.push([px + pad * Math.cos(ang), py + pad * Math.sin(ang)]);
      }
    }
    exp.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
    const lower: Point2D[] = [];
    for (const p of exp) {
      while (lower.length >= 2) {
        const p1 = lower[lower.length - 2];
        const p2 = lower[lower.length - 1];
        if (!(p1 && p2) || orient2d(p1, p2, p) > 0) break;
        lower.pop();
      }
      lower.push(p);
    }
    const upper: Point2D[] = [];
    for (let i = exp.length - 1; i >= 0; i--) {
      const p = exp[i];
      if (!p) continue;
      while (upper.length >= 2) {
        const p1 = upper[upper.length - 2];
        const p2 = upper[upper.length - 1];
        if (!(p1 && p2) || orient2d(p1, p2, p) > 0) break;
        upper.pop();
      }
      upper.push(p);
    }
    lower.pop();
    upper.pop();
    return lower.concat(upper);
  };

  const syncGraphBufferCoords = (): void => {
    const nodes = currentGraph.nodes ?? [];
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      if (!n) continue;
      const idx = graphBuffer.nodeIndexById.get(n.id);
      if (idx === undefined) continue;
      graphBuffer.x[idx] = n.x ?? 0;
      graphBuffer.y[idx] = n.y ?? 0;
      const curFlags = graphBuffer.nodeFlags[idx] ?? 0;
      graphBuffer.nodeFlags[idx] = pinnedNodePositions.has(n.id)
        ? curFlags | NodeFlag.Pinned
        : curFlags & ~NodeFlag.Pinned;
    }
    graphBuffer.rebuildSpatialIndex();
  };

  const recomputeClusterGeometry = (cl: StudioCluster): void => {
    const memberNodes: StudioNode[] = [];
    for (const mid of cl.member_ids || []) {
      const n = nodeMap.get(mid);
      if (n) memberNodes.push(n);
    }
    if (!memberNodes.length) return;

    // Compute core cluster geometry from unpinned members (or all members if all are pinned)
    // so outlier-dragged pinned nodes detach cleanly with a dashed tether instead of stretching cl.hull.
    const unpinned = memberNodes.filter((n) => !pinnedNodePositions.has(n.id));
    const baseMembers = unpinned.length > 0 ? unpinned : memberNodes;
    let sx = 0;
    let sy = 0;
    for (const n of baseMembers) {
      sx += n.x ?? 0;
      sy += n.y ?? 0;
    }
    const coreCx = sx / baseMembers.length;
    const coreCy = sy / baseMembers.length;
    let maxCoreRadius = 0;
    for (const n of baseMembers) {
      const d = Math.hypot((n.x ?? 0) - coreCx, (n.y ?? 0) - coreCy);
      if (d > maxCoreRadius) maxCoreRadius = d;
    }

    const outlierLimit = maxCoreRadius + 140;
    const hullPts: Point2D[] = [];
    const outliers: StudioNode[] = [];
    let hsx = 0;
    let hsy = 0;
    for (const n of memberNodes) {
      const nx = n.x ?? 0;
      const ny = n.y ?? 0;
      const isOutlier =
        pinnedNodePositions.has(n.id) &&
        unpinned.length > 0 &&
        Math.hypot(nx - coreCx, ny - coreCy) > outlierLimit;
      if (isOutlier) {
        outliers.push(n);
      } else {
        hullPts.push([nx, ny]);
        hsx += nx;
        hsy += ny;
      }
    }
    if (!hullPts.length) return;
    cl.cx = hsx / hullPts.length;
    cl.cy = hsy / hullPts.length;
    let maxD = 0;
    for (const [px, py] of hullPts) {
      const d = Math.hypot(px - cl.cx, py - cl.cy);
      if (d > maxD) maxD = d;
    }
    cl.radius = maxD + 48;
    cl.hull = computeHullPadded(hullPts, 42);
    cl._outlierTethers = outliers.map((n) => {
      const toX = n.x ?? 0;
      const toY = n.y ?? 0;
      const dx = toX - cl.cx;
      const dy = toY - cl.cy;
      const dist = Math.hypot(dx, dy) || 1;
      const perim = Math.min(cl.radius ?? 48, dist);
      return {
        fromX: cl.cx + (dx / dist) * perim,
        fromY: cl.cy + (dy / dist) * perim,
        toX,
        toY,
        nodeId: n.id,
      };
    });
  };

  const rebuildLeafFans = (): void => {
    leafFanGroups = new Map();
    hiddenByLeafFan = new Set();
    if (!condenseLeafFans) return;
    const byHubSig = new Map<string, LeafFanGroup>();
    for (const n of currentGraph.nodes ?? []) {
      if (n.kind === "folded_cohort" || n.kind === "shared_segment") continue;
      const peers = adjMap.get(n.id);
      if (!peers) continue;
      const nbrs = Array.from(peers)
        .filter((id) => id !== n.id)
        .sort();
      if (nbrs.length >= 1 && nbrs.length <= 2 && ((n.tier ?? 0) >= 4 || nbrs.length === 1)) {
        const sig = nbrs.join("|");
        let grp = byHubSig.get(sig);
        if (!grp) {
          grp = { sig, hubs: nbrs, members: [], x: 0, y: 0 };
          byHubSig.set(sig, grp);
        }
        grp.members.push(n);
      }
    }
    for (const [sig, grp] of byHubSig.entries()) {
      const minGroupSize = grp.hubs.length === 1 ? 2 : 3;
      if (grp.members.length >= minGroupSize && !expandedFanKeys.has(sig)) {
        let sx = 0;
        let sy = 0;
        for (const m of grp.members) {
          sx += m.x ?? 0;
          sy += m.y ?? 0;
          hiddenByLeafFan.add(m.id);
        }
        grp.x = sx / grp.members.length;
        grp.y = sy / grp.members.length;
        leafFanGroups.set(sig, grp);
      }
    }
  };

  const indexGraph = (g: StudioGraph): void => {
    currentGraph = g;
    nodeMap.clear();
    adjMap.clear();
    clusterMap.clear();
    originalNodePositions.clear();
    resolvedEdges = [];
    (g.nodes || []).forEach((n) => {
      nodeMap.set(n.id, n);
      adjMap.set(n.id, new Set([n.id]));
      originalNodePositions.set(n.id, { x: n.x ?? 0, y: n.y ?? 0 });
    });
    (g.edges || []).forEach((e) => {
      const s = nodeMap.get(e.source);
      const t = nodeMap.get(e.target);
      if (!(s && t)) return;
      adjMap.get(s.id)?.add(t.id);
      adjMap.get(t.id)?.add(s.id);
      resolvedEdges.push({ edge: e, s, t });
    });
    (g.clusters || []).forEach((cl, idx) => {
      cl._colorIdx = idx;
      clusterMap.set(cl.id, cl);
    });
    graphBuffer = new GraphBuffer(g);
    syncGraphBufferCoords();
    if (window.__hcStudio) {
      window.__hcStudio.graphBuffer = graphBuffer;
    }
    rebuildLeafFans();
    stage.dataset.nodeCount = String((g.nodes || []).length);
    const statsPill = $("viz-stats-pill");
    if (statsPill && g.stats) {
      statsPill.textContent = `${g.stats.visible_nodes} visible nodes · ${g.stats.visible_edges} edges · ${g.stats.folded_cohorts} cohorts · ${g.stats.snowflake_count} snowflakes`;
    }
  };

  indexGraph(currentGraph);

  const protoColor = (proto: string | undefined, status: string | undefined): string => {
    if (status === "down") return "#f87171";
    if (status === "degraded") return "#f59e0b";
    if (status === "blocked") return "#a855f7";
    switch ((proto || "").toLowerCase()) {
      case "bgp":
        return "#38bdf8";
      case "ospf":
        return "#34d399";
      case "isis":
        return "#a78bfa";
      case "stp":
        return "#f59e0b";
      case "mlag":
        return "#fb923c";
      case "vxlan":
      case "evpn":
        return "#c084fc";
      case "l1":
        return "#22c55e";
      default:
        return "#60a5fa";
    }
  };
  const verdictColor = (v: string | undefined): string =>
    v === "unverifiable" ? "#ef4444" : v === "conditional" ? "#f59e0b" : "#22c55e";
  const roleAccent = (n: StudioNode): string => {
    if (n.is_snowflake) return "#f59e0b";
    if (n.kind === "folded_cohort") return "#818cf8";
    if (n.kind === "shared_segment") return "#22d3ee";
    if (n.kind === "virtual_server") return "#a78bfa";
    switch (n.role) {
      case "firewall":
        return "#fb7185";
      case "load_balancer":
        return "#c084fc";
      case "switch":
        return "#2dd4bf";
      case "router":
        return "#38bdf8";
      default:
        return "#60a5fa";
    }
  };
  const roleGlyphChar = (n: StudioNode): string => {
    if (n.kind === "folded_cohort") return "⊞";
    if (n.kind === "shared_segment") return "⇌";
    if (n.kind === "virtual_server") return "◈";
    if (n.kind === "host") return "▭";
    switch (n.role) {
      case "firewall":
        return "⛨";
      case "load_balancer":
        return "⇄";
      case "switch":
        return "▤";
      case "router":
        return "◎";
      default:
        return "●";
    }
  };

  const resizeCanvas = (): { w: number; h: number } => {
    const rect = stage.getBoundingClientRect();
    const w = Math.max(1, Math.floor(rect.width || stage.clientWidth || 800));
    const h = Math.max(1, Math.floor(rect.height || stage.clientHeight || 560));
    const nodeCount = currentGraph?.nodes?.length || 0;
    const baseDpr = window.__hcStudio?.computeCappedDpr
      ? window.__hcStudio.computeCappedDpr(nodeCount, window.devicePixelRatio || 1)
      : Math.min(window.devicePixelRatio || 1, nodeCount > 500 ? 1.5 : 2);
    const dpr = Math.min(baseDpr, Math.sqrt(4_194_304 / Math.max(1, w * h)));
    if (canvasEl.width !== Math.floor(w * dpr) || canvasEl.height !== Math.floor(h * dpr)) {
      canvasEl.width = Math.floor(w * dpr);
      canvasEl.height = Math.floor(h * dpr);
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return { w, h };
  };

  const fitCanvas2D = (initial = false): void => {
    const { w, h } = resizeCanvas();
    const nodes = currentGraph.nodes ?? [];
    if (!nodes.length) {
      cTx = 0;
      cTy = 0;
      cScale = 1;
      scheduleDraw();
      return;
    }
    let minX = Number.POSITIVE_INFINITY;
    let maxX = Number.NEGATIVE_INFINITY;
    let minY = Number.POSITIVE_INFINITY;
    let maxY = Number.NEGATIVE_INFINITY;
    nodes.forEach((n) => {
      const nx = n.x ?? 0;
      const ny = n.y ?? 0;
      if (nx < minX) minX = nx;
      if (nx > maxX) maxX = nx;
      if (ny < minY) minY = ny;
      if (ny > maxY) maxY = ny;
    });
    const bw = Math.max(240, maxX - minX + NODE_W + 100);
    const bh = Math.max(180, maxY - minY + NODE_H + 100);
    const padX = Math.max(16, w * 0.04);
    const padTop = 64;
    const padBottom = 46;
    const availW = Math.max(120, w - padX * 2);
    const availH = Math.max(120, h - padTop - padBottom);
    const tightFit = Math.max(0.05, Math.min(1.35, Math.min(availW / bw, availH / bh)));
    const midX = (minX + maxX) / 2;
    const midY = (minY + maxY) / 2;
    if (initial && !isOrganic() && tightFit < 0.55 && nodes.length <= 120) {
      cScale = 0.55;
      cTx = w / 2 - midX * cScale;
      cTy = padTop - (minY - NODE_H / 2) * cScale;
    } else {
      cScale = tightFit;
      cTx = w / 2 - midX * cScale;
      cTy = padTop + availH / 2 - midY * cScale;
    }
    const zLabel = $("viz-zoom-pct");
    const pct = `${Math.round(cScale * 100)}%`;
    stage.dataset.zoomPct = pct;
    if (zLabel && canvasActive) zLabel.textContent = pct;
    scheduleDraw();
  };

  const zoomCanvasAt = (factor: number, sx: number, sy: number): void => {
    const next = Math.min(3.5, Math.max(0.04, cScale * factor));
    const ratio = next / cScale;
    cTx = sx - (sx - cTx) * ratio;
    cTy = sy - (sy - cTy) * ratio;
    cScale = next;
    const zLabel = $("viz-zoom-pct");
    const pct = `${Math.round(cScale * 100)}%`;
    stage.dataset.zoomPct = pct;
    if (zLabel && canvasActive) zLabel.textContent = pct;
    scheduleDraw();
  };

  const screenToWorld = (sx: number, sy: number): { wx: number; wy: number } => ({
    wx: (sx - cTx) / cScale,
    wy: (sy - cTy) / cScale,
  });

  const hitTestClusterHeader = (wx: number, wy: number): string | null => {
    for (const [cid, box] of clusterHeaderBoxes.entries()) {
      if (wx >= box.x && wx <= box.x + box.w && wy >= box.y && wy <= box.y + box.h) return cid;
    }
    return null;
  };

  const hitTestLeafFan = (wx: number, wy: number): string | null => {
    for (const [sig, grp] of leafFanGroups.entries()) {
      if (Math.hypot(wx - grp.x, wy - grp.y) <= 28) return sig;
    }
    return null;
  };

  const hitTestNode = (wx: number, wy: number): StudioNode | null => {
    const organic = isOrganic();
    const hw = organic
      ? Math.max(24, 16 / cScale)
      : cScale < 0.25
        ? Math.max(28, 12 / cScale)
        : NODE_W / 2;
    const hh = organic
      ? Math.max(24, 16 / cScale)
      : cScale < 0.25
        ? Math.max(28, 12 / cScale)
        : NODE_H / 2;
    const candidates = graphBuffer.queryViewport(wx - hw, wy - hh, wx + hw, wy + hh);
    const nodes = currentGraph.nodes ?? [];
    for (let ci = candidates.length - 1; ci >= 0; ci--) {
      const idx = candidates[ci];
      if (idx === undefined) continue;
      const n = nodes[idx];
      if (!n) continue;
      if (hiddenByLeafFan.has(n.id)) continue;
      if (n.cluster_id && collapsedClusters.has(n.cluster_id)) continue;
      const nx = n.x ?? 0;
      const ny = n.y ?? 0;
      if (organic) {
        if (Math.hypot(wx - nx, wy - ny) <= hw) return n;
      } else if (Math.abs(wx - nx) <= hw && Math.abs(wy - ny) <= hh) {
        return n;
      }
    }
    return null;
  };

  const hitTestEdge = (wx: number, wy: number): StudioEdge | null => {
    const tol = Math.max(6, 8 / cScale);
    const tol2 = tol * tol;
    let best: StudioEdge | null = null;
    let bestD2 = tol2;

    for (const { edge, s, t } of resolvedEdges) {
      if (edge.protocol && hiddenProtos.has(edge.protocol)) continue;
      if (hiddenByLeafFan.has(s.id) || hiddenByLeafFan.has(t.id)) continue;
      const sx = s.x ?? 0;
      const sy = s.y ?? 0;
      const tx2 = t.x ?? 0;
      const ty2 = t.y ?? 0;
      const minX = Math.min(sx, tx2) - tol;
      const maxX = Math.max(sx, tx2) + tol;
      const minY = Math.min(sy, ty2) - tol;
      const maxY = Math.max(sy, ty2) + tol;
      if (wx < minX || wx > maxX || wy < minY || wy > maxY) continue;
      const dx = tx2 - sx;
      const dy = ty2 - sy;
      const len2 = dx * dx + dy * dy || 1;
      const u = Math.max(0, Math.min(1, ((wx - sx) * dx + (wy - sy) * dy) / len2));
      const px = sx + u * dx;
      const py = sy + u * dy;
      const d2 = (wx - px) * (wx - px) + (wy - py) * (wy - py);
      if (d2 < bestD2) {
        bestD2 = d2;
        best = edge;
      }
    }
    return best;
  };

  const clusterGatewayPortal = (a: StudioCluster, b: StudioCluster): { x: number; y: number } => {
    const dx = b.cx - a.cx;
    const dy = b.cy - a.cy;
    const d = Math.hypot(dx, dy) || 1;
    const r = Math.min((a.radius || 60) * 0.86, d * 0.45);
    return { x: a.cx + (dx / d) * r, y: a.cy + (dy / d) * r };
  };

  const traceSmoothHull = (hull: Point2D[]): void => {
    const n = hull.length;
    if (n < 3) return;
    const first = hull[0];
    const last = hull[n - 1];
    if (!(first && last)) return;
    const sx = 0.5 * (last[0] + first[0]);
    const sy = 0.5 * (last[1] + first[1]);
    ctx.beginPath();
    ctx.moveTo(sx, sy);
    for (let i = 0; i < n; i++) {
      const cur = hull[i];
      const nxt = hull[(i + 1) % n];
      if (!(cur && nxt)) continue;
      ctx.quadraticCurveTo(cur[0], cur[1], 0.5 * (cur[0] + nxt[0]), 0.5 * (cur[1] + nxt[1]));
    }
    ctx.closePath();
  };

  const draw = () => {
    rafPending = false;
    if (!canvasActive) return;
    const { w, h } = resizeCanvas();
    const isLight = document.documentElement.dataset.theme === "light";
    const organic = isOrganic();
    ctx.fillStyle = isLight ? "#f8fafc" : "#090e1a";
    ctx.fillRect(0, 0, w, h);

    const vMinX = -cTx / cScale - NODE_W;
    const vMaxX = (w - cTx) / cScale + NODE_W;
    const vMinY = -cTy / cScale - NODE_H;
    const vMaxY = (h - cTy) / cScale + NODE_H;

    const focusNodeId = inspector.getSelectedNodeId() || hoveredNodeId;
    const focusPeers = focusNodeId ? adjMap.get(focusNodeId) : null;
    const focusEdgeObj = inspector.getSelectedEdgeId()
      ? resolvedEdges.find((r) => r.edge.id === inspector.getSelectedEdgeId())
      : hoveredEdgeId
        ? resolvedEdges.find((r) => r.edge.id === hoveredEdgeId)
        : null;
    const focusCluster = hoveredClusterId ? clusterMap.get(hoveredClusterId) : null;
    const focusClusterSet = focusCluster ? new Set(focusCluster.member_ids || []) : null;
    const hasSpotlight = Boolean(focusPeers || focusEdgeObj || focusClusterSet);

    ctx.save();
    ctx.translate(cTx, cTy);
    ctx.scale(cScale, cScale);
    clusterHeaderBoxes.clear();

    // 1. Cluster Hulls (Organic/Radial) or Pod Frames (Hierarchical)
    if (organic && Array.isArray(currentGraph.clusters)) {
      for (let ci = 0; ci < currentGraph.clusters.length; ci++) {
        const cl = currentGraph.clusters[ci];
        if (!cl) continue;
        const pal = CLUSTER_COLORS[ci % CLUSTER_COLORS.length] ?? DEFAULT_CLUSTER_COLOR;
        const isCollapsed = collapsedClusters.has(cl.id);
        if (isCollapsed) {
          ctx.save();
          ctx.beginPath();
          ctx.arc(cl.cx, cl.cy, 34, 0, Math.PI * 2);
          ctx.fillStyle = isLight ? "rgba(255,255,255,0.94)" : "rgba(15,23,42,0.92)";
          ctx.strokeStyle = pal.pill;
          ctx.lineWidth = 2.4;
          ctx.fill();
          ctx.stroke();
          ctx.fillStyle = isLight ? "#0f172a" : "#f8fafc";
          ctx.font = "700 11px ui-sans-serif, system-ui, sans-serif";
          ctx.textAlign = "center";
          ctx.textBaseline = "middle";
          ctx.fillText(`×${(cl.member_ids || []).length}`, cl.cx, cl.cy - 4);
          ctx.font = "500 9.5px ui-monospace, monospace";
          ctx.fillStyle = pal.pill;
          const shortC = cl.label.length > 14 ? `${cl.label.slice(0, 13)}…` : cl.label;
          ctx.fillText(shortC, cl.cx, cl.cy + 11);
          clusterHeaderBoxes.set(cl.id, { x: cl.cx - 36, y: cl.cy - 36, w: 72, h: 72 });
          ctx.restore();
          continue;
        }
        if (!cl.hull || cl.hull.length < 3) continue;
        let minY = Number.POSITIVE_INFINITY;
        for (const p of cl.hull) {
          if (p[1] < minY) minY = p[1];
        }
        traceSmoothHull(cl.hull);
        ctx.fillStyle = isLight ? "rgba(56,189,248,0.05)" : pal.fill;
        ctx.strokeStyle = hoveredClusterId === cl.id ? pal.pill : pal.stroke;
        ctx.lineWidth =
          (hoveredClusterId === cl.id ? 2.2 : 1.3) / Math.max(0.4, Math.min(1.5, cScale));
        ctx.fill();
        ctx.stroke();

        // Subtle dashed tethers from cluster perimeter to outlier-dragged pinned nodes
        if (cl._outlierTethers?.length) {
          ctx.save();
          ctx.setLineDash([4 / Math.max(0.4, cScale), 4 / Math.max(0.4, cScale)]);
          ctx.strokeStyle = pal.stroke;
          ctx.lineWidth = 1.2 / Math.max(0.4, Math.min(1.5, cScale));
          for (const tether of cl._outlierTethers) {
            ctx.beginPath();
            ctx.moveTo(tether.fromX, tether.fromY);
            ctx.lineTo(tether.toX, tether.toY);
            ctx.stroke();
          }
          ctx.restore();
        }

        // Cluster header pill (double-click to collapse/expand, drag to move cluster)
        if (cScale >= 0.16) {
          const count = (cl.member_ids || []).length;
          const pillTxt = `${cl.label.length > 22 ? `${cl.label.slice(0, 21)}…` : cl.label} · ${count}`;
          ctx.font = "600 10.5px ui-sans-serif, system-ui, sans-serif";
          const pw = ctx.measureText(pillTxt).width + 18;
          const ph = 20;
          const px = cl.cx - pw / 2;
          const py = minY - ph / 2 - 2;
          clusterHeaderBoxes.set(cl.id, { x: px, y: py, w: pw, h: ph });
          ctx.fillStyle = isLight ? "rgba(255,255,255,0.92)" : "rgba(15,23,42,0.9)";
          ctx.strokeStyle = pal.stroke;
          ctx.lineWidth = 1.1;
          ctx.beginPath();
          ctx.roundRect(px, py, pw, ph, 10);
          ctx.fill();
          ctx.stroke();
          ctx.fillStyle = isLight ? "#0f172a" : "#e2e8f0";
          ctx.textAlign = "center";
          ctx.textBaseline = "middle";
          ctx.fillText(pillTxt, cl.cx, py + ph / 2);
        }
      }
    } else if (cScale >= 0.35 && Array.isArray(currentGraph.groups)) {
      ctx.lineWidth = 1.2 / cScale;
      ctx.setLineDash([6 / cScale, 4 / cScale]);
      currentGraph.groups.forEach((gr) => {
        if (gr.kind !== "pod" || !gr.member_ids?.length) return;
        let gx1 = Number.POSITIVE_INFINITY;
        let gy1 = Number.POSITIVE_INFINITY;
        let gx2 = Number.NEGATIVE_INFINITY;
        let gy2 = Number.NEGATIVE_INFINITY;
        gr.member_ids.forEach((mid) => {
          const n = nodeMap.get(mid);
          if (!n) return;
          const nx = n.x ?? 0;
          const ny = n.y ?? 0;
          if (nx < gx1) gx1 = nx;
          if (nx > gx2) gx2 = nx;
          if (ny < gy1) gy1 = ny;
          if (ny > gy2) gy2 = ny;
        });
        if (
          !Number.isFinite(gx1) ||
          gx2 + NODE_W < vMinX ||
          gx1 - NODE_W > vMaxX ||
          gy2 + NODE_H < vMinY ||
          gy1 - NODE_H > vMaxY
        )
          return;
        const pad = 18;
        ctx.strokeStyle = isLight ? "rgba(56,189,248,0.45)" : "rgba(56,189,248,0.28)";
        ctx.fillStyle = isLight ? "rgba(56,189,248,0.04)" : "rgba(56,189,248,0.05)";
        ctx.fillRect(
          gx1 - NODE_W / 2 - pad,
          gy1 - NODE_H / 2 - pad,
          gx2 - gx1 + NODE_W + pad * 2,
          gy2 - gy1 + NODE_H + pad * 2,
        );
        ctx.strokeRect(
          gx1 - NODE_W / 2 - pad,
          gy1 - NODE_H / 2 - pad,
          gx2 - gx1 + NODE_W + pad * 2,
          gy2 - gy1 + NODE_H + pad * 2,
        );
      });
      ctx.setLineDash([]);
    }

    // 2. Frustum-culled Edges (Hierarchical Cubic Bézier Bundling in Organic Mode)
    const denseEdges = resolvedEdges.length > 80;
    const endpointPos = (n: StudioNode): { x: number; y: number } => {
      if (n.cluster_id && collapsedClusters.has(n.cluster_id)) {
        const cl = clusterMap.get(n.cluster_id);
        if (cl) return { x: cl.cx, y: cl.cy };
      }
      return { x: n.x ?? 0, y: n.y ?? 0 };
    };

    // Reserve visible node glyph + hostname pill bounding boxes so edge labels never collide with nodes or each other.
    const placedLabelBoxes: RectBox[] = [];
    const overlapsPlacedLabel = (x: number, y: number, w: number, h: number): boolean => {
      for (const box of placedLabelBoxes) {
        if (x < box.x + box.w && x + w > box.x && y < box.y + box.h && y + h > box.y) return true;
      }
      return false;
    };
    const graphNodes = currentGraph.nodes ?? [];
    const showEdgeLabels =
      labelsMode === "on" ||
      (labelsMode === "auto" && (cScale >= 1.25 || (hasSpotlight && cScale >= 0.55)));
    if (showEdgeLabels) {
      for (const n of graphNodes) {
        if (hiddenByLeafFan.has(n.id)) continue;
        if (n.cluster_id && collapsedClusters.has(n.cluster_id)) continue;
        const nx = n.x ?? 0;
        const ny = n.y ?? 0;
        if (nx < vMinX || nx > vMaxX || ny < vMinY || ny > vMaxY) continue;
        placedLabelBoxes.push({ x: nx - 74, y: ny - 24, w: 148, h: 74 });
      }
    }

    for (const { edge, s, t } of resolvedEdges) {
      if (edge.protocol && hiddenProtos.has(edge.protocol)) continue;
      if (hiddenByLeafFan.has(s.id) || hiddenByLeafFan.has(t.id)) continue;
      if (s.cluster_id && s.cluster_id === t.cluster_id && collapsedClusters.has(s.cluster_id))
        continue;
      const ps = endpointPos(s);
      const pt = endpointPos(t);
      if (
        Math.max(ps.x, pt.x) < vMinX ||
        Math.min(ps.x, pt.x) > vMaxX ||
        Math.max(ps.y, pt.y) < vMinY ||
        Math.min(ps.y, pt.y) > vMaxY
      )
        continue;
      const isProblem =
        edge.status === "down" || edge.status === "degraded" || edge.status === "blocked";
      const lit =
        !hasSpotlight ||
        (focusPeers && (edge.source === focusNodeId || edge.target === focusNodeId)) ||
        (focusEdgeObj && focusEdgeObj.edge.id === edge.id) ||
        (focusClusterSet && (focusClusterSet.has(edge.source) || focusClusterSet.has(edge.target)));

      if (lit && hasSpotlight) {
        ctx.globalAlpha = 0.95;
      } else if (!lit) {
        ctx.globalAlpha = 0.05;
      } else if (isProblem) {
        ctx.globalAlpha = 0.92;
      } else if (organic && denseEdges) {
        ctx.globalAlpha = 0.18;
      } else {
        ctx.globalAlpha = cScale < 0.25 ? 0.5 : 0.78;
      }

      ctx.strokeStyle = protoColor(edge.protocol, edge.status);
      const bundleCount = edge.bundle_count ?? 1;
      const baseW = isProblem ? 2.4 : lit && hasSpotlight ? 2.6 : bundleCount > 1 ? 1.8 : 1.1;
      ctx.lineWidth = baseW / Math.max(0.45, Math.min(1.5, cScale));
      if (lit && hasSpotlight) {
        ctx.setLineDash([7, 5]);
        ctx.lineDashOffset = -dashOffset;
      } else {
        ctx.setLineDash([]);
      }

      ctx.beginPath();
      ctx.moveTo(ps.x, ps.y);
      let labelX = (ps.x + pt.x) / 2;
      let labelY = (ps.y + pt.y) / 2;
      if (bundleBeta <= 0.005) {
        ctx.lineTo(pt.x, pt.y);
      } else {
        const ca = organic && s.cluster_id ? clusterMap.get(s.cluster_id) : null;
        const cb = organic && t.cluster_id ? clusterMap.get(t.cluster_id) : null;
        if (ca && cb && ca.id !== cb.id) {
          const g1 = clusterGatewayPortal(ca, cb);
          const g2 = clusterGatewayPortal(cb, ca);
          const p1x = ps.x + (g1.x - ps.x) * bundleBeta;
          const p1y = ps.y + (g1.y - ps.y) * bundleBeta;
          const p2x = pt.x + (g2.x - pt.x) * bundleBeta;
          const p2y = pt.y + (g2.y - pt.y) * bundleBeta;
          ctx.bezierCurveTo(p1x, p1y, p2x, p2y, pt.x, pt.y);
          labelX = 0.125 * ps.x + 0.375 * p1x + 0.375 * p2x + 0.125 * pt.x;
          labelY = 0.125 * ps.y + 0.375 * p1y + 0.375 * p2y + 0.125 * pt.y;
        } else {
          const dx = pt.x - ps.x;
          const dy = pt.y - ps.y;
          const bend = 0.22 * bundleBeta;
          const qx = (ps.x + pt.x) / 2 - dy * bend;
          const qy = (ps.y + pt.y) / 2 + dx * bend;
          ctx.quadraticCurveTo(qx, qy, pt.x, pt.y);
          labelX = 0.25 * ps.x + 0.5 * qx + 0.25 * pt.x;
          labelY = 0.25 * ps.y + 0.5 * qy + 0.25 * pt.y;
        }
      }
      ctx.stroke();
      ctx.setLineDash([]);

      // Edge labels at high zoom, spotlight, or Labels: On (never in Labels: Off)
      if (lit && showEdgeLabels && edge.label) {
        ctx.globalAlpha = 0.94;
        ctx.font = "600 10px ui-monospace, SFMono-Regular, monospace";
        const lbl = bundleCount > 1 ? `${edge.label} ×${bundleCount}` : edge.label;
        const tw = ctx.measureText(lbl).width + 12;
        const bx = labelX - tw / 2;
        const by = labelY - 8.5;
        const bh = 17;
        if (labelsMode === "on" || !overlapsPlacedLabel(bx - 3, by - 3, tw + 6, bh + 6)) {
          placedLabelBoxes.push({ x: bx - 3, y: by - 3, w: tw + 6, h: bh + 6 });
          ctx.fillStyle = isLight ? "rgba(255,255,255,0.92)" : "rgba(15,23,42,0.92)";
          ctx.beginPath();
          ctx.roundRect(bx, by, tw, bh, 5);
          ctx.fill();
          ctx.fillStyle = isLight ? "#0f172a" : "#e2e8f0";
          ctx.textAlign = "center";
          ctx.textBaseline = "middle";
          ctx.fillText(lbl, labelX, labelY);
        }
      }
    }

    // 2b. Leaf Fan Satellite Badges (when Condense Leaf Fans is active)
    for (const [, grp] of leafFanGroups.entries()) {
      ctx.globalAlpha = 0.85;
      for (const hid of grp.hubs) {
        const hub = nodeMap.get(hid);
        if (!hub) continue;
        ctx.strokeStyle = "#38bdf8";
        ctx.lineWidth = 2.0 / Math.max(0.5, Math.min(1.5, cScale));
        ctx.beginPath();
        ctx.moveTo(hub.x ?? 0, hub.y ?? 0);
        ctx.lineTo(grp.x, grp.y);
        ctx.stroke();
      }
      ctx.beginPath();
      ctx.arc(grp.x, grp.y, 24, 0, Math.PI * 2);
      ctx.fillStyle = isLight ? "#ffffff" : "#0f172a";
      ctx.strokeStyle = "#2dd4bf";
      ctx.lineWidth = 2.2;
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = "#2dd4bf";
      ctx.font = "700 10.5px ui-monospace, monospace";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(`×${grp.members.length}`, grp.x, grp.y - 4);
      ctx.font = "600 8.5px ui-sans-serif, system-ui, sans-serif";
      ctx.fillStyle = isLight ? "#334155" : "#cbd5e1";
      ctx.fillText("Access", grp.x, grp.y + 8);
    }

    // 3. Flatbush R-tree Frustum-culled Nodes (Compact Circular Role Glyphs in Organic Mode, 3-Tier Cards in Hierarchical)
    const visibleNodeIndices = graphBuffer.queryViewport(vMinX, vMinY, vMaxX, vMaxY);
    for (let vi = 0; vi < visibleNodeIndices.length; vi++) {
      const idx = visibleNodeIndices[vi];
      if (idx === undefined) continue;
      const n = graphNodes[idx];
      if (!n) continue;
      if (hiddenByLeafFan.has(n.id)) continue;
      if (n.cluster_id && collapsedClusters.has(n.cluster_id)) continue;
      const nx = n.x ?? 0;
      const ny = n.y ?? 0;
      const lit =
        !hasSpotlight ||
        focusPeers?.has(n.id) ||
        (focusEdgeObj && (focusEdgeObj.s.id === n.id || focusEdgeObj.t.id === n.id)) ||
        focusClusterSet?.has(n.id);
      const isSel = n.id === inspector.getSelectedNodeId() || n.id === hoveredNodeId;
      const nLabel = n.label ?? "";
      ctx.globalAlpha = lit ? 1 : 0.16;

      if (organic) {
        const baseR = n.kind === "folded_cohort" ? 22 : n.kind === "shared_segment" ? 15 : 18;
        const r = cCompact ? Math.max(11, baseR - 4) : baseR;
        const accent = roleAccent(n);
        const halo = verdictColor(n.epistemic_verdict);
        // Epistemic status halo ring
        ctx.beginPath();
        ctx.arc(nx, ny, r + 3.2, 0, Math.PI * 2);
        ctx.strokeStyle = isSel ? "#38bdf8" : halo;
        ctx.lineWidth = isSel ? 3.0 : 2.0;
        ctx.stroke();
        // Compact circular glyph body
        ctx.beginPath();
        ctx.arc(nx, ny, r, 0, Math.PI * 2);
        ctx.fillStyle = isLight ? "#ffffff" : "#0f172a";
        ctx.strokeStyle = isSel ? "#38bdf8" : accent;
        ctx.lineWidth = isSel ? 2.4 : 1.6;
        ctx.fill();
        ctx.stroke();
        // Role icon inside circle
        if (cScale >= 0.22) {
          ctx.fillStyle = accent;
          ctx.font = `700 ${cCompact ? 11 : 13}px ui-sans-serif, system-ui, sans-serif`;
          ctx.textAlign = "center";
          ctx.textBaseline = "middle";
          ctx.fillText(roleGlyphChar(n), nx, ny + 0.5);
        }
        // Labels: On always draws; Labels: Off never draws; Labels: Auto uses semantic zoom
        const showNodeLabel =
          labelsMode === "on" ||
          (labelsMode === "auto" && (isSel || cScale >= 0.38 || (hasSpotlight && lit)));
        if (showNodeLabel) {
          const shortLbl = nLabel.length > 20 ? `${nLabel.slice(0, 19)}…` : nLabel;
          ctx.font = "600 10px ui-monospace, SFMono-Regular, monospace";
          const tw = ctx.measureText(shortLbl).width + 10;
          const ly = ny + r + 11;
          ctx.fillStyle = isLight ? "rgba(255,255,255,0.9)" : "rgba(15,23,42,0.88)";
          ctx.beginPath();
          ctx.roundRect(nx - tw / 2, ly - 7.5, tw, 15, 7);
          ctx.fill();
          ctx.fillStyle = isLight ? "#0f172a" : "#f1f5f9";
          ctx.textAlign = "center";
          ctx.textBaseline = "middle";
          ctx.fillText(shortLbl, nx, ly);
          if (!cCompact) {
            const detailSub = [n.role, n.platform || "", n.tier_label || ""]
              .filter(Boolean)
              .join(" · ");
            if (detailSub) {
              ctx.font = "500 9px ui-sans-serif, system-ui, sans-serif";
              ctx.fillStyle = isLight ? "#475569" : "#94a3b8";
              ctx.fillText(detailSub, nx, ly + 13);
            }
          }
        }
      } else if (cScale < 0.25) {
        const r = cCompact ? 10 : n.kind === "folded_cohort" ? 24 : 14;
        ctx.beginPath();
        ctx.arc(nx, ny, r, 0, Math.PI * 2);
        ctx.fillStyle = isSel
          ? "#38bdf8"
          : n.kind === "folded_cohort"
            ? "#6366f1"
            : verdictColor(n.epistemic_verdict);
        ctx.fill();
        if (isSel) {
          ctx.strokeStyle = "#ffffff";
          ctx.lineWidth = 4;
          ctx.stroke();
        }
        if (labelsMode === "on" && nLabel) {
          const shortLbl = nLabel.length > 20 ? `${nLabel.slice(0, 19)}…` : nLabel;
          ctx.font = "600 10px ui-monospace, SFMono-Regular, monospace";
          const tw = ctx.measureText(shortLbl).width + 10;
          const ly = ny + r + 11;
          ctx.fillStyle = isLight ? "rgba(255,255,255,0.9)" : "rgba(15,23,42,0.88)";
          ctx.beginPath();
          ctx.roundRect(nx - tw / 2, ly - 7.5, tw, 15, 7);
          ctx.fill();
          ctx.fillStyle = isLight ? "#0f172a" : "#f1f5f9";
          ctx.textAlign = "center";
          ctx.textBaseline = "middle";
          ctx.fillText(shortLbl, nx, ly);
        }
      } else if (cCompact || cScale < 0.35) {
        const bw = cCompact ? 160 : 172;
        const bh = cCompact ? 32 : 36;
        const bx = nx - bw / 2;
        const by = ny - bh / 2;
        ctx.fillStyle = isLight ? "#ffffff" : "#111827";
        ctx.strokeStyle = isSel
          ? "#38bdf8"
          : n.kind === "folded_cohort"
            ? "#818cf8"
            : isLight
              ? "#cbd5e1"
              : "#334155";
        ctx.lineWidth = isSel ? 2.6 : 1.4;
        ctx.fillRect(bx, by, bw, bh);
        ctx.strokeRect(bx, by, bw, bh);
        ctx.fillStyle = verdictColor(n.epistemic_verdict);
        ctx.fillRect(bx, by, 4, bh);
        if (labelsMode !== "off") {
          ctx.fillStyle = isLight ? "#0f172a" : "#f1f5f9";
          ctx.font = "600 11.5px ui-monospace, SFMono-Regular, monospace";
          ctx.textAlign = "left";
          ctx.textBaseline = "middle";
          const shortLbl = nLabel.length > 22 ? `${nLabel.slice(0, 21)}…` : nLabel;
          ctx.fillText(shortLbl, bx + 11, ny);
        }
      } else {
        const bx = nx - NODE_W / 2;
        const by = ny - NODE_H / 2;
        ctx.fillStyle = isLight ? "#ffffff" : "#0f172a";
        ctx.strokeStyle = isSel
          ? "#38bdf8"
          : n.is_snowflake
            ? "#f59e0b"
            : n.kind === "folded_cohort"
              ? "#818cf8"
              : isLight
                ? "#cbd5e1"
                : "#334155";
        ctx.lineWidth = isSel ? 2.8 : 1.4;
        ctx.fillRect(bx, by, NODE_W, NODE_H);
        ctx.strokeRect(bx, by, NODE_W, NODE_H);
        ctx.fillStyle = verdictColor(n.epistemic_verdict);
        ctx.fillRect(bx, by, 5, NODE_H);
        if (labelsMode !== "off") {
          ctx.fillStyle = isLight ? "#0f172a" : "#f8fafc";
          ctx.font = "600 12px ui-monospace, SFMono-Regular, monospace";
          ctx.textAlign = "left";
          ctx.textBaseline = "top";
          const title = nLabel.length > 24 ? `${nLabel.slice(0, 23)}…` : nLabel;
          ctx.fillText(title, bx + 12, by + 10);
          ctx.fillStyle = isLight ? "#475569" : "#94a3b8";
          ctx.font = "500 10.5px -apple-system, BlinkMacSystemFont, sans-serif";
          const ifaceChip = n.metadata?.interfaces ? `${n.metadata.interfaces} ifaces` : "";
          const sub = [n.role, n.platform || "", n.tier_label || "", ifaceChip]
            .filter(Boolean)
            .join(" · ");
          ctx.fillText(sub.length > 30 ? `${sub.slice(0, 29)}…` : sub, bx + 12, by + 30);
        }
      }
    }
    if (
      window.__hcActiveFlowDag &&
      window.__hcStudio?.renderPathsOnCanvas2D &&
      window.__hcStudio.graphBuffer
    ) {
      const gb = window.__hcStudio.graphBuffer;
      for (const cn of graphNodes) {
        const bi = gb.nodeIndexById.get(cn.id);
        if (bi !== undefined) {
          gb.x[bi] = cn.x ?? 0;
          gb.y[bi] = cn.y ?? 0;
        }
      }
      const flowPhase = (performance.now() * 0.00055) % 1;
      window.__hcStudio.renderPathsOnCanvas2D(ctx, window.__hcActiveFlowDag, gb, flowPhase);
    }
    ctx.restore();

    if ((hasSpotlight || window.__hcActiveFlowDag) && canvasActive) {
      dashOffset = (dashOffset + 0.45) % 24;
      scheduleDraw();
    }
  };

  const scheduleDraw = (): void => {
    if (!rafPending && canvasActive) {
      rafPending = true;
      requestAnimationFrame(draw);
    }
  };
  window.__hcCanvasRedraw = scheduleDraw;

  // Velocity-Verlet local drag relaxation (60fps) when Physics: Live is explicitly enabled.
  const relaxLocalPhysics = (draggedNode: StudioNode): void => {
    if (!(physicsLive && draggedNode)) return;
    const peers = adjMap.get(draggedNode.id);
    if (!peers) return;
    const nbrs: StudioNode[] = [];
    for (const id of peers) {
      if (id === draggedNode.id) continue;
      const nb = nodeMap.get(id);
      if (nb) nbrs.push(nb);
    }
    const rest = 150;
    const touchedClusters = new Set<string>();
    if (draggedNode.cluster_id) touchedClusters.add(draggedNode.cluster_id);
    const dragX = draggedNode.x ?? 0;
    const dragY = draggedNode.y ?? 0;
    for (const nb of nbrs) {
      if (pinnedNodePositions.has(nb.id)) continue;
      const dx = (nb.x ?? 0) - dragX;
      const dy = (nb.y ?? 0) - dragY;
      const d = Math.hypot(dx, dy) || 1;
      const f = (rest - d) * 0.08;
      nb._vx = ((nb._vx || 0) + (dx / d) * f) * 0.72;
      nb._vy = ((nb._vy || 0) + (dy / d) * f) * 0.72;
      nb.x = (nb.x ?? 0) + nb._vx;
      nb.y = (nb.y ?? 0) + nb._vy;
      if (nb.cluster_id) touchedClusters.add(nb.cluster_id);
    }
    // Pairwise repulsion among immediate unpinned neighbors so they glide around each other cleanly
    for (let i = 0; i < nbrs.length; i++) {
      for (let j = i + 1; j < nbrs.length; j++) {
        const a = nbrs[i];
        const b = nbrs[j];
        if (!(a && b)) continue;
        const aPinned = pinnedNodePositions.has(a.id);
        const bPinned = pinnedNodePositions.has(b.id);
        if (aPinned && bPinned) continue;
        const dx = (b.x ?? 0) - (a.x ?? 0);
        const dy = (b.y ?? 0) - (a.y ?? 0);
        const d = Math.hypot(dx, dy) || 1;
        if (d < 110) {
          const push = (110 - d) * 0.16;
          if (!aPinned) {
            a.x = (a.x ?? 0) - (dx / d) * (bPinned ? push * 2 : push);
            a.y = (a.y ?? 0) - (dy / d) * (bPinned ? push * 2 : push);
          }
          if (!bPinned) {
            b.x = (b.x ?? 0) + (dx / d) * (aPinned ? push * 2 : push);
            b.y = (b.y ?? 0) + (dy / d) * (aPinned ? push * 2 : push);
          }
        }
      }
    }
    for (const cid of touchedClusters) {
      const cl = clusterMap.get(cid);
      if (cl) recomputeClusterGeometry(cl);
    }
  };

  const stopPhysicsLoop = (): void => {
    if (physicsRafId !== null) {
      cancelAnimationFrame(physicsRafId);
      physicsRafId = null;
    }
  };

  const applySvgBundleBeta = (): void => {
    if (!svg) return;
    const organic = isOrganic();
    for (const { edge, s, t } of resolvedEdges) {
      const edgeEl = svg.querySelector(`.viz-edge[data-edge-id="${CSS.escape(edge.id)}"]`);
      const pathEl = edgeEl?.querySelector(".viz-edge-path");
      if (!pathEl) continue;
      const sx = s.x ?? 0;
      const sy = s.y ?? 0;
      const tx2 = t.x ?? 0;
      const ty2 = t.y ?? 0;
      let d: string;
      if (bundleBeta <= 0.005) {
        d = `M ${sx.toFixed(1)} ${sy.toFixed(1)} L ${tx2.toFixed(1)} ${ty2.toFixed(1)}`;
      } else {
        const ca = organic && s.cluster_id ? clusterMap.get(s.cluster_id) : null;
        const cb = organic && t.cluster_id ? clusterMap.get(t.cluster_id) : null;
        if (ca && cb && ca.id !== cb.id) {
          const g1 = clusterGatewayPortal(ca, cb);
          const g2 = clusterGatewayPortal(cb, ca);
          const p1x = sx + (g1.x - sx) * bundleBeta;
          const p1y = sy + (g1.y - sy) * bundleBeta;
          const p2x = tx2 + (g2.x - tx2) * bundleBeta;
          const p2y = ty2 + (g2.y - ty2) * bundleBeta;
          d = `M ${sx.toFixed(1)} ${sy.toFixed(1)} C ${p1x.toFixed(1)} ${p1y.toFixed(1)}, ${p2x.toFixed(1)} ${p2y.toFixed(1)}, ${tx2.toFixed(1)} ${ty2.toFixed(1)}`;
        } else {
          const dx = tx2 - sx;
          const dy = ty2 - sy;
          const bend = 0.22 * bundleBeta;
          const qx = (sx + tx2) / 2 - dy * bend;
          const qy = (sy + ty2) / 2 + dx * bend;
          d = `M ${sx.toFixed(1)} ${sy.toFixed(1)} Q ${qx.toFixed(1)} ${qy.toFixed(1)} ${tx2.toFixed(1)} ${ty2.toFixed(1)}`;
        }
      }
      pathEl.setAttribute("d", d);
    }
  };

  const applySvgLeafFans = (): void => {
    if (!svg) return;
    $$(".viz-leaf-fan-badge", svg).forEach((el) => {
      el.remove();
    });
    $$(".viz-node[data-node-id]", svg).forEach((el) => {
      const nid = el.getAttribute("data-node-id");
      if (nid && (el instanceof SVGElement || el instanceof HTMLElement)) {
        el.style.display = hiddenByLeafFan.has(nid) ? "none" : "";
      }
    });
    for (const { edge, s, t } of resolvedEdges) {
      const edgeEl = svg.querySelector(`.viz-edge[data-edge-id="${CSS.escape(edge.id)}"]`);
      if (edgeEl instanceof SVGElement || edgeEl instanceof HTMLElement) {
        const hiddenByProto = Boolean(edge.protocol && hiddenProtos.has(edge.protocol));
        const hiddenByFan = hiddenByLeafFan.has(s.id) || hiddenByLeafFan.has(t.id);
        edgeEl.style.display = hiddenByProto || hiddenByFan ? "none" : "";
      }
    }
    const vp = svg.querySelector("#viz-viewport");
    if (vp && condenseLeafFans && leafFanGroups.size > 0) {
      const ns = "http://www.w3.org/2000/svg";
      for (const [sig, grp] of leafFanGroups.entries()) {
        const g = document.createElementNS(ns, "g");
        g.setAttribute("class", "viz-leaf-fan-badge");
        g.setAttribute("data-fan-sig", sig);
        g.setAttribute("transform", `translate(${grp.x.toFixed(1)},${grp.y.toFixed(1)})`);
        const circle = document.createElementNS(ns, "circle");
        circle.setAttribute("r", "24");
        circle.setAttribute("fill", "#0f172a");
        circle.setAttribute("stroke", "#2dd4bf");
        circle.setAttribute("stroke-width", "2.2");
        const txt = document.createElementNS(ns, "text");
        txt.setAttribute("text-anchor", "middle");
        txt.setAttribute("dominant-baseline", "central");
        txt.setAttribute("fill", "#2dd4bf");
        txt.setAttribute("font-size", "11");
        txt.textContent = `×${grp.members.length}`;
        g.appendChild(circle);
        g.appendChild(txt);
        g.addEventListener("click", () => {
          expandedFanKeys.add(sig);
          rebuildLeafFans();
          applySvgLeafFans();
          scheduleDraw();
        });
        vp.appendChild(g);
      }
    }
  };

  const stepPhysicsTick = (): number => {
    const nodes = currentGraph.nodes ?? [];
    if (!nodes.length) return 0;
    const fx = new Float64Array(nodes.length);
    const fy = new Float64Array(nodes.length);
    const idxById = new Map<string, number>();
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      if (n) idxById.set(n.id, i);
    }

    // 1. Edge spring attraction toward ideal rest length
    const restLen = 160;
    const springK = 0.035;
    for (const { s, t } of resolvedEdges) {
      if (hiddenByLeafFan.has(s.id) || hiddenByLeafFan.has(t.id)) continue;
      const si = idxById.get(s.id);
      const ti = idxById.get(t.id);
      if (si === undefined || ti === undefined) continue;
      const dx = (t.x ?? 0) - (s.x ?? 0);
      const dy = (t.y ?? 0) - (s.y ?? 0);
      const d = Math.hypot(dx, dy) || 1;
      const force = (d - restLen) * springK;
      const ux = dx / d;
      const uy = dy / d;
      fx[si] = (fx[si] ?? 0) + ux * force;
      fy[si] = (fy[si] ?? 0) + uy * force;
      fx[ti] = (fx[ti] ?? 0) - ux * force;
      fy[ti] = (fy[ti] ?? 0) - uy * force;
    }

    // 2. Bounded pairwise repulsion (spatial query for large fleets, direct pairs for small graphs)
    const repRadius = 180;
    const repK = 0.08;
    for (let i = 0; i < nodes.length; i++) {
      const a = nodes[i];
      if (!a || hiddenByLeafFan.has(a.id)) continue;
      const ax = a.x ?? 0;
      const ay = a.y ?? 0;
      const neighbors =
        nodes.length <= 200
          ? null
          : graphBuffer.queryViewport(
              ax - repRadius,
              ay - repRadius,
              ax + repRadius,
              ay + repRadius,
            );
      const startJ = neighbors ? 0 : i + 1;
      const endJ = neighbors ? neighbors.length : nodes.length;
      for (let k = startJ; k < endJ; k++) {
        const j = neighbors ? (neighbors[k] ?? -1) : k;
        if (j <= i) continue;
        const b = nodes[j];
        if (!b || hiddenByLeafFan.has(b.id)) continue;
        const dx = (b.x ?? 0) - ax;
        const dy = (b.y ?? 0) - ay;
        const d = Math.hypot(dx, dy) || 0.5;
        if (d < repRadius) {
          const push = (repRadius - d) * repK;
          const ux = dx / d;
          const uy = dy / d;
          fx[i] = (fx[i] ?? 0) - ux * push;
          fy[i] = (fy[i] ?? 0) - uy * push;
          fx[j] = (fx[j] ?? 0) + ux * push;
          fy[j] = (fy[j] ?? 0) + uy * push;
        }
      }
    }

    // 3. Integrate velocities with damping & clamped step, strictly respecting pinned nodes
    let maxDisp = 0;
    for (let i = 0; i < nodes.length; i++) {
      const n = nodes[i];
      if (!n || pinnedNodePositions.has(n.id) || hiddenByLeafFan.has(n.id)) continue;
      const vx = ((n._vx || 0) + (fx[i] ?? 0)) * 0.78;
      const vy = ((n._vy || 0) + (fy[i] ?? 0)) * 0.78;
      const mag = Math.hypot(vx, vy);
      const clamp = mag > 14 ? 14 / mag : 1;
      const dx = vx * clamp;
      const dy = vy * clamp;
      n._vx = dx;
      n._vy = dy;
      n.x = (n.x ?? 0) + dx;
      n.y = (n.y ?? 0) + dy;
      const disp = Math.hypot(dx, dy);
      if (disp > maxDisp) maxDisp = disp;
    }

    for (const cl of clusterMap.values()) {
      recomputeClusterGeometry(cl);
    }
    syncGraphBufferCoords();
    if (!canvasActive && svg) {
      applySvgBundleBeta();
    }
    scheduleDraw();
    return maxDisp;
  };

  const startPhysicsLoop = (): void => {
    stopPhysicsLoop();
    physicsTicks = 0;
    const tick = (): void => {
      physicsRafId = null;
      if (!physicsLive) return;
      physicsTicks += 1;
      const maxDisp = stepPhysicsTick();
      if (physicsLive && physicsTicks < MAX_PHYSICS_TICKS && maxDisp >= 0.15) {
        physicsRafId = requestAnimationFrame(tick);
      }
    };
    physicsRafId = requestAnimationFrame(tick);
  };

  const applyDensity = (compact: boolean, persist = false): void => {
    cCompact = compact;
    if (persist) writeStore("hc-studio-density", compact ? "compact" : "detailed");
    stage.classList.toggle("is-compact", compact);
    stage.dataset.density = compact ? "compact" : "detailed";
    const btn = $("viz-density-toggle");
    if (btn) {
      btn.textContent = compact ? "Compact" : "Detailed";
      btn.classList.toggle("is-active", compact);
      btn.setAttribute("aria-pressed", String(compact));
    }
    inspector.applySvgDensity(compact);
    scheduleDraw();
  };

  const applyLabels = (mode: LabelsMode, persist = false): void => {
    labelsMode = mode;
    if (persist) writeStore("hc-studio-labels", mode);
    stage.dataset.labelsMode = mode;
    const btn = $("viz-labels-toggle");
    if (btn) {
      btn.textContent =
        mode === "on" ? "Labels: On" : mode === "off" ? "Labels: Off" : "Labels: Auto";
      btn.classList.toggle("is-active", mode === "on");
      btn.setAttribute("aria-pressed", String(mode !== "auto"));
    }
    inspector.applySvgLabels(mode);
    scheduleDraw();
  };

  const applyBundleBeta = (val: number): void => {
    bundleBeta = Math.max(0, Math.min(1, Number.isFinite(val) ? val : 0));
    const formatted = bundleBeta.toFixed(2);
    stage.dataset.bundleBeta = formatted;
    if (betaSlider instanceof HTMLInputElement) {
      betaSlider.value = String(bundleBeta);
      betaSlider.title = `Edge bundling β = ${formatted}`;
    }
    const valEl = $("viz-bundle-beta-val");
    if (valEl) valEl.textContent = formatted;
    applySvgBundleBeta();
    scheduleDraw();
  };

  const setPhysicsLive = (live: boolean): void => {
    physicsLive = live;
    stage.dataset.physicsMode = live ? "live" : "pinned";
    const physicsBtn = $("viz-physics-toggle");
    if (physicsBtn) {
      physicsBtn.textContent = live ? "Physics: Live" : "Physics: Pinned";
      physicsBtn.setAttribute("aria-pressed", String(live));
      physicsBtn.classList.toggle("is-active", live);
    }
    if (live) startPhysicsLoop();
    else stopPhysicsLoop();
  };

  const setCondenseLeafFans = (enabled: boolean): void => {
    condenseLeafFans = enabled;
    expandedFanKeys.clear();
    rebuildLeafFans();
    stage.dataset.condenseLeafFans = String(enabled);
    stage.dataset.condensedLeaves = String(hiddenByLeafFan.size);
    const leafFansBtn = $("viz-leaf-fans-toggle");
    if (leafFansBtn) {
      leafFansBtn.classList.toggle("is-active", enabled);
      leafFansBtn.setAttribute("aria-pressed", String(enabled));
      leafFansBtn.textContent = enabled
        ? hiddenByLeafFan.size > 0
          ? `Leaf Fans: Condensed (${hiddenByLeafFan.size})`
          : "Leaf Fans: Condensed"
        : "Condense Leaf Fans";
    }
    applySvgLeafFans();
    scheduleDraw();
  };

  const syncRendererToggle = (): void => {
    if (!svg) {
      canvasActive = true;
      stage.dataset.renderMode = "canvas";
      canvasEl.style.display = "block";
      if (svgHost) svgHost.style.display = "none";
      if (toggleBtn) {
        const nodeCount = (currentGraph.nodes ?? []).length;
        toggleBtn.textContent = nodeCount > 120 ? "Canvas Only (N > 120)" : "Canvas Only";
        toggleBtn.classList.add("is-active");
        toggleBtn.setAttribute("aria-pressed", "true");
        toggleBtn.setAttribute("aria-disabled", "true");
        if (toggleBtn instanceof HTMLButtonElement) toggleBtn.disabled = true;
        toggleBtn.title =
          "Canvas Only: inline SVG is omitted on large topologies (N > 120) for 60fps performance. Use the SVG export pill to download static SVG.";
      }
      return;
    }
    stage.dataset.renderMode = canvasActive ? "canvas" : "svg";
    canvasEl.style.display = canvasActive ? "block" : "none";
    if (svgHost) svgHost.style.display = canvasActive ? "none" : "block";
    if (toggleBtn) {
      toggleBtn.textContent = canvasActive ? "Canvas (60fps)" : "SVG / Canvas";
      toggleBtn.classList.toggle("is-active", canvasActive);
      toggleBtn.setAttribute("aria-pressed", String(canvasActive));
      toggleBtn.removeAttribute("aria-disabled");
      if (toggleBtn instanceof HTMLButtonElement) toggleBtn.disabled = false;
      toggleBtn.title = canvasActive
        ? "Canvas 2D active — click to switch to SVG renderer"
        : "SVG active — click to switch to hardware-accelerated Canvas 2D renderer";
    }
  };

  const setCanvasMode = (enabled: boolean): void => {
    canvasActive = enabled || !svg;
    syncRendererToggle();
    if (canvasActive) {
      fitCanvas2D(true);
    } else {
      inspector.fitCanvas(false);
      inspector.syncSvgZoomReadout();
      inspector.applySvgDensity(cCompact);
      inspector.applySvgLabels(labelsMode);
      applySvgBundleBeta();
      applySvgLeafFans();
    }
  };

  if (toggleBtn) {
    toggleBtn.addEventListener("click", () => {
      if (!svg) return;
      setCanvasMode(!canvasActive);
    });
  }

  // Wire Bundle Tightness (β), Physics Pin/Live, and Condense Leaf Fans
  if (betaSlider instanceof HTMLInputElement) {
    const onBetaChange = (): void => {
      applyBundleBeta(Number(betaSlider.value));
    };
    betaSlider.addEventListener("input", onBetaChange);
    betaSlider.addEventListener("change", onBetaChange);
  }
  onClick("viz-physics-toggle", () => {
    setPhysicsLive(!physicsLive);
  });
  onClick("viz-leaf-fans-toggle", () => {
    setCondenseLeafFans(!condenseLeafFans);
  });

  // Pan, Trackpad Pinch-Zoom, Node/Cluster Drag Physics, Double-Click Cluster Collapse & Click
  let cPanning = false;
  let cMoved = false;
  let cStartX = 0;
  let cStartY = 0;
  let cBaseTx = 0;
  let cBaseTy = 0;
  let draggingNode: StudioNode | null = null;
  let draggingCluster: StudioCluster | null = null;
  let dragLastW = { wx: 0, wy: 0 };

  canvasEl.addEventListener(
    "wheel",
    (ev) => {
      if (!canvasActive) return;
      ev.preventDefault();
      const rect = canvasEl.getBoundingClientRect();
      if (ev.ctrlKey) {
        zoomCanvasAt(Math.exp(-ev.deltaY * 0.012), ev.clientX - rect.left, ev.clientY - rect.top);
      } else if (!ev.metaKey) {
        cTx -= ev.deltaX;
        cTy -= ev.deltaY;
        scheduleDraw();
      }
    },
    { passive: false },
  );

  canvasEl.addEventListener("pointerdown", (ev) => {
    if (!canvasActive) return;
    if (ev.shiftKey || ev.altKey) {
      cMoved = false;
      return;
    }
    const rect = canvasEl.getBoundingClientRect();
    const { wx, wy } = screenToWorld(ev.clientX - rect.left, ev.clientY - rect.top);
    cMoved = false;
    cStartX = ev.clientX;
    cStartY = ev.clientY;
    dragLastW = { wx, wy };

    if (isOrganic()) {
      const cid = hitTestClusterHeader(wx, wy);
      if (cid) {
        draggingCluster = clusterMap.get(cid) || null;
        stage.classList.add("is-panning");
        return;
      }
      const hitN = hitTestNode(wx, wy);
      if (hitN) {
        draggingNode = hitN;
        stage.classList.add("is-panning");
        return;
      }
    }
    cPanning = true;
    stage.classList.add("is-panning");
    cBaseTx = cTx;
    cBaseTy = cTy;
  });

  window.addEventListener("pointermove", (ev) => {
    if (!canvasActive) return;
    const rect = canvasEl.getBoundingClientRect();
    const { wx, wy } = screenToWorld(ev.clientX - rect.left, ev.clientY - rect.top);
    if (draggingNode) {
      if (Math.abs(ev.clientX - cStartX) > 3 || Math.abs(ev.clientY - cStartY) > 3) cMoved = true;
      draggingNode.x = wx;
      draggingNode.y = wy;
      if (cMoved) {
        pinnedNodePositions.set(draggingNode.id, { x: wx, y: wy });
      }
      if (physicsLive) {
        relaxLocalPhysics(draggingNode);
      } else if (draggingNode.cluster_id) {
        const cl = clusterMap.get(draggingNode.cluster_id);
        if (cl) recomputeClusterGeometry(cl);
      }
      scheduleDraw();
    } else if (draggingCluster) {
      if (Math.abs(ev.clientX - cStartX) > 3 || Math.abs(ev.clientY - cStartY) > 3) cMoved = true;
      const dwx = wx - dragLastW.wx;
      const dwy = wy - dragLastW.wy;
      dragLastW = { wx, wy };
      draggingCluster.cx += dwx;
      draggingCluster.cy += dwy;
      for (const mid of draggingCluster.member_ids || []) {
        const m = nodeMap.get(mid);
        if (m) {
          m.x = (m.x ?? 0) + dwx;
          m.y = (m.y ?? 0) + dwy;
        }
      }
      if (Array.isArray(draggingCluster.hull)) {
        draggingCluster.hull = draggingCluster.hull.map(([hx, hy]) => [hx + dwx, hy + dwy]);
      }
      scheduleDraw();
    } else if (cPanning) {
      const dx = ev.clientX - cStartX;
      const dy = ev.clientY - cStartY;
      if (Math.abs(dx) > 3 || Math.abs(dy) > 3) cMoved = true;
      cTx = cBaseTx + dx;
      cTy = cBaseTy + dy;
      scheduleDraw();
    } else if (ev.target === canvasEl) {
      const cid = isOrganic() ? hitTestClusterHeader(wx, wy) : null;
      const n = cid ? null : hitTestNode(wx, wy);
      const e = cid || n ? null : hitTestEdge(wx, wy);
      const nextN = n ? n.id : null;
      const nextE = e ? e.id : null;
      if (nextN !== hoveredNodeId || nextE !== hoveredEdgeId || cid !== hoveredClusterId) {
        hoveredNodeId = nextN;
        hoveredEdgeId = nextE;
        hoveredClusterId = cid;
        canvasEl.style.cursor = nextN || nextE || cid ? "pointer" : "grab";
        scheduleDraw();
      }
    }
  });

  window.addEventListener("pointerup", () => {
    if (draggingNode || draggingCluster) {
      if (draggingNode && cMoved) {
        pinnedNodePositions.set(draggingNode.id, {
          x: draggingNode.x ?? 0,
          y: draggingNode.y ?? 0,
        });
      }
      syncGraphBufferCoords();
      if (condenseLeafFans) rebuildLeafFans();
      draggingNode = null;
      draggingCluster = null;
      stage.classList.remove("is-panning");
      scheduleDraw();
      return;
    }
    if (!cPanning) return;
    cPanning = false;
    stage.classList.remove("is-panning");
  });

  canvasEl.addEventListener("dblclick", (ev) => {
    if (!(canvasActive && isOrganic())) return;
    const rect = canvasEl.getBoundingClientRect();
    const { wx, wy } = screenToWorld(ev.clientX - rect.left, ev.clientY - rect.top);
    const cid = hitTestClusterHeader(wx, wy);
    if (cid) {
      if (collapsedClusters.has(cid)) collapsedClusters.delete(cid);
      else collapsedClusters.add(cid);
      scheduleDraw();
      return;
    }
    const hitN = hitTestNode(wx, wy);
    if (hitN && pinnedNodePositions.has(hitN.id)) {
      pinnedNodePositions.delete(hitN.id);
      if (hitN.cluster_id) {
        const cl = clusterMap.get(hitN.cluster_id);
        if (cl) recomputeClusterGeometry(cl);
      }
      syncGraphBufferCoords();
      scheduleDraw();
    }
  });

  canvasEl.addEventListener("click", (ev) => {
    if (!canvasActive || cMoved) return;
    const rect = canvasEl.getBoundingClientRect();
    const { wx, wy } = screenToWorld(ev.clientX - rect.left, ev.clientY - rect.top);
    const fanSig = hitTestLeafFan(wx, wy);
    if (fanSig) {
      expandedFanKeys.add(fanSig);
      rebuildLeafFans();
      scheduleDraw();
      return;
    }
    const n = hitTestNode(wx, wy);
    if (n) {
      if (ev.altKey && window.__hcStudio?.handleAltSeverNode) {
        window.__hcStudio.handleAltSeverNode(n.id);
        scheduleDraw();
        return;
      }
      if (ev.shiftKey && window.__hcStudio?.handleShiftPickNode) {
        window.__hcStudio.handleShiftPickNode(n.id);
        scheduleDraw();
        return;
      }
      inspector.openDeviceInspector(n.id);
      scheduleDraw();
      return;
    }
    const e = hitTestEdge(wx, wy);
    if (e) {
      if (ev.altKey && window.__hcStudio?.handleAltSeverEdge) {
        const sId = e.source || "";
        const tId = e.target || "";
        window.__hcStudio.handleAltSeverEdge(sId && tId ? `${sId}↔${tId}` : e.id);
        scheduleDraw();
        return;
      }
      inspector.openEdgeInspector(e.id);
      scheduleDraw();
      return;
    }
    inspector.closeDrawer();
  });

  // Phase 1.3: AJAX /graph?compact=true Transitions + AbortController + Loading Feedback + 250ms Interpolation
  let graphSwapController: AbortController | null = null;
  const swapGraphAjax = async (params: URLSearchParams, pushHistory = true): Promise<boolean> => {
    const snapId = params.get("snapshot") || meta?.snapshot;
    if (!snapId) return false;
    const apiParams = new URLSearchParams();
    [
      "lens",
      "group_by",
      "layout",
      "include_mgmt",
      "fold",
      "expand_cohort",
      "node_regex",
      "cohort_regex",
      "expand_all",
      "coi",
      "coi_hops",
    ].forEach((k) => {
      const v = params.get(k);
      if (v !== null && v !== "") apiParams.set(k, v);
    });
    apiParams.set("compact", "true");
    if (graphSwapController) {
      graphSwapController.abort();
    }
    const ctrl = new AbortController();
    graphSwapController = ctrl;
    const statsPill = $("viz-stats-pill");
    const prevStatsText = statsPill ? statsPill.textContent : null;
    stage.classList.add("is-loading");
    stage.setAttribute("aria-busy", "true");
    if (statsPill) statsPill.textContent = "Loading topology…";
    try {
      const res = await fetch(
        `/api/v1/snapshots/${encodeURIComponent(snapId)}/graph?${apiParams.toString()}`,
        { signal: ctrl.signal },
      );
      if (ctrl.signal.aborted) return true;
      if (!res.ok) {
        if (statsPill && prevStatsText !== null) statsPill.textContent = prevStatsText;
        return false;
      }
      const nextGraph = (await res.json()) as StudioGraph;
      if (ctrl.signal.aborted) return true;
      const prevPos = new Map<string, { x: number; y: number }>();
      for (const n of currentGraph.nodes ?? []) {
        prevPos.set(n.id, { x: n.x ?? 0, y: n.y ?? 0 });
      }
      const nextLayoutMode = nextGraph.layout_mode || "";
      const sameContext = snapId === currentSnapshotId && nextLayoutMode === currentLayoutMode;
      currentSnapshotId = snapId;
      currentLayoutMode = nextLayoutMode;
      if (!sameContext) {
        collapsedClusters.clear();
        pinnedNodePositions.clear();
      }
      const targets = new Map<string, { x: number; y: number }>();
      for (const n of nextGraph.nodes ?? []) {
        const pinned = sameContext ? pinnedNodePositions.get(n.id) : undefined;
        if (pinned) {
          n.x = pinned.x;
          n.y = pinned.y;
          targets.set(n.id, { x: pinned.x, y: pinned.y });
        } else {
          targets.set(n.id, { x: n.x ?? 0, y: n.y ?? 0 });
        }
      }

      expandedFanKeys.clear();
      stopPhysicsLoop();
      indexGraph(nextGraph);
      if (sameContext && pinnedNodePositions.size > 0) {
        for (const cl of clusterMap.values()) {
          recomputeClusterGeometry(cl);
        }
      }
      syncRendererToggle();
      if (condenseLeafFans) setCondenseLeafFans(true);
      if (physicsLive) startPhysicsLoop();
      if (window.__hcStudio?.syncGraphFromCanvas) window.__hcStudio.syncGraphFromCanvas(nextGraph);
      if (!canvasActive) setCanvasMode(true);

      if (pushHistory && window.history?.pushState) {
        const nextUrl = `/?${params.toString()}`;
        window.history.pushState({ hcTopo: params.toString() }, "", nextUrl);
      }
      // Sync active lens pill & form controls (lens, group_by, layout)
      const nextLens = params.get("lens") || nextGraph.lens || "l3_routing";
      $$("[data-lens-pill]").forEach((el) => {
        el.classList.toggle("active", el.getAttribute("data-lens-pill") === nextLens);
      });
      const form = $("topo-projection-form");
      const lensInput = form?.querySelector('input[name="lens"]');
      if (lensInput instanceof HTMLInputElement) lensInput.value = nextLens;
      const groupSel = form?.querySelector('select[name="group_by"]');
      const groupByParam = params.get("group_by");
      if (groupSel instanceof HTMLSelectElement && groupByParam) groupSel.value = groupByParam;
      const layoutSel = form?.querySelector('select[name="layout"]');
      const layoutParam = params.get("layout");
      if (layoutSel instanceof HTMLSelectElement && layoutParam) layoutSel.value = layoutParam;

      // Smooth 250ms ease-out cubic position interpolation
      const startTime = performance.now();
      const dur = 250;
      const stepAnim = (now: number): void => {
        const rawT = Math.min(1, (now - startTime) / dur);
        const ease = 1 - (1 - rawT) ** 3;
        const animNodes = currentGraph.nodes ?? [];
        for (const n of animNodes) {
          const p0 = prevPos.get(n.id);
          const p1 = targets.get(n.id);
          if (p0 && p1) {
            n.x = p0.x + (p1.x - p0.x) * ease;
            n.y = p0.y + (p1.y - p0.y) * ease;
          }
        }
        if (rawT < 1) {
          scheduleDraw();
          requestAnimationFrame(stepAnim);
        } else {
          for (const n of animNodes) {
            const p1 = targets.get(n.id);
            if (p1) {
              n.x = p1.x;
              n.y = p1.y;
            }
          }
          syncGraphBufferCoords();
          fitCanvas2D();
        }
      };
      if (prevPos.size > 0 && (currentGraph.nodes ?? []).some((n) => prevPos.has(n.id))) {
        requestAnimationFrame(stepAnim);
      } else {
        fitCanvas2D();
      }
      return true;
    } catch {
      if (ctrl.signal.aborted) return true;
      if (statsPill && prevStatsText !== null) statsPill.textContent = prevStatsText;
      return false;
    } finally {
      if (graphSwapController === ctrl) {
        graphSwapController = null;
        stage.classList.remove("is-loading");
        stage.removeAttribute("aria-busy");
      }
    }
  };
  window.__hcSwapGraphAjax = swapGraphAjax;

  $$("[data-lens-pill]").forEach((pillEl) => {
    pillEl.addEventListener("click", async (ev) => {
      const mev = ev as MouseEvent;
      if (!canvasActive || mev.metaKey || mev.ctrlKey || mev.shiftKey) return;
      const href = pillEl.getAttribute("href");
      if (!href) return;
      ev.preventDefault();
      const u = new URL(href, window.location.origin);
      const ok = await swapGraphAjax(u.searchParams, true);
      if (!ok) window.location.href = href;
    });
  });
  window.addEventListener("popstate", () => {
    if (!canvasActive) return;
    const params = new URLSearchParams(window.location.search);
    if (params.get("tab") === "topology" || !params.get("tab")) {
      void swapGraphAjax(params, false);
    }
  });

  // Wire shared toolbar buttons & protocol chips (Canvas + SVG unified)
  onClick("viz-zoom-in", () => {
    if (canvasActive) {
      const r = stage.getBoundingClientRect();
      const w = r.width || stage.clientWidth || 800;
      const h = r.height || stage.clientHeight || 560;
      zoomCanvasAt(1.22, w / 2, h / 2);
    }
  });
  onClick("viz-zoom-out", () => {
    if (canvasActive) {
      const r = stage.getBoundingClientRect();
      const w = r.width || stage.clientWidth || 800;
      const h = r.height || stage.clientHeight || 560;
      zoomCanvasAt(0.82, w / 2, h / 2);
    }
  });
  onClick("viz-fit", () => {
    if (canvasActive) fitCanvas2D();
  });
  onClick("viz-reset", () => {
    setPhysicsLive(false);
    pinnedNodePositions.clear();
    collapsedClusters.clear();
    expandedFanKeys.clear();
    hoveredNodeId = null;
    hoveredEdgeId = null;
    hoveredClusterId = null;
    for (const n of currentGraph.nodes ?? []) {
      const orig = originalNodePositions.get(n.id);
      if (orig) {
        n.x = orig.x;
        n.y = orig.y;
      }
      n._vx = 0;
      n._vy = 0;
    }
    hiddenProtos.clear();
    $$("[data-proto-toggle]").forEach((chip) => {
      chip.classList.remove("is-off");
    });
    if (condenseLeafFans) setCondenseLeafFans(false);
    else applySvgLeafFans();
    for (const cl of clusterMap.values()) {
      recomputeClusterGeometry(cl);
    }
    syncGraphBufferCoords();
    inspector.closeDrawer();
    if (canvasActive) {
      fitCanvas2D(false);
    } else {
      applySvgBundleBeta();
      inspector.fitCanvas(false);
      inspector.syncSvgZoomReadout();
    }
  });
  onClick("viz-density-toggle", () => {
    applyDensity(!cCompact, true);
  });
  onClick("viz-labels-toggle", () => {
    const next: LabelsMode = labelsMode === "auto" ? "on" : labelsMode === "on" ? "off" : "auto";
    applyLabels(next, true);
  });
  $$("[data-proto-toggle]").forEach((chip) => {
    chip.addEventListener("click", () => {
      const p = chip.getAttribute("data-proto-toggle");
      if (!p) return;
      if (chip.classList.contains("is-off")) hiddenProtos.add(p);
      else hiddenProtos.delete(p);
      applySvgLeafFans();
      scheduleDraw();
    });
  });

  if (typeof ResizeObserver !== "undefined") {
    new ResizeObserver(() => {
      if (canvasActive) scheduleDraw();
    }).observe(stage);
  }
  applyDensity(cCompact, false);
  applyLabels(labelsMode, false);
  applyBundleBeta(bundleBeta);
  setPhysicsLive(false);
  setCondenseLeafFans(false);
  syncRendererToggle();
  if (canvasActive) setCanvasMode(true);
}
