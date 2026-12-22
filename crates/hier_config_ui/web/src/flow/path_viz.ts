import type { GraphBuffer } from "../canvas/graph_store";
import type { ReachabilityAnalyzeResponse, RichTraceBranchWire, RichTraceHopWire } from "./types";

export type HopDisposition = "accepted" | "dropped" | "loop" | "overlay";

export type TraceHopWire = RichTraceHopWire;

export interface TraceBranchWire {
  disposition?: string;
  hops?: TraceHopWire[];
}

export interface TracePayloadWire {
  traces?: TraceBranchWire[];
  forward_traces?: TraceBranchWire[];
  return_traces?: TraceBranchWire[];
  asymmetric_return?: boolean;
  hops?: TraceHopWire[];
  disposition?: string;
}

export interface VisualPathSegment {
  direction: "forward" | "return";
  branchIdx: number;
  hopIdx: number;
  fromNodeIdx: number;
  toNodeIdx: number;
  fromLabel: string;
  toLabel: string;
  fromFolded: boolean;
  toFolded: boolean;
  disposition: HopDisposition;
  isOverlay: boolean;
  isAsymmetric: boolean;
  encapLabel: string | null;
}

export interface VisualDropMarker {
  direction: "forward" | "return";
  branchIdx: number;
  hopIdx: number;
  nodeIdx: number;
  device: string;
  reason: string;
  disposition: HopDisposition;
  folded: boolean;
  anchorLabel: string;
}

export interface VisualHopBadge {
  direction: "forward" | "return";
  branchIdx: number;
  hopIdx: number;
  badgeText: string;
  nodeIdx: number;
  device: string;
  folded: boolean;
  anchorLabel: string;
  hop: TraceHopWire;
}

export interface VisualTransformBadge {
  direction: "forward" | "return";
  branchIdx: number;
  hopIdx: number;
  nodeIdx: number;
  device: string;
  kind:
    | "mpls"
    | "srv6"
    | "nat"
    | "nat64"
    | "vxlan"
    | "mtu_drop"
    | "acl_drop"
    | "copp_drop"
    | "mpls_bypass"
    | "asymmetric";
  text: string;
}

export interface MultipathDag {
  branchCount: number;
  returnBranchCount: number;
  segments: VisualPathSegment[];
  returnSegments: VisualPathSegment[];
  drops: VisualDropMarker[];
  badges: VisualHopBadge[];
  transformBadges: VisualTransformBadge[];
  traversedDevices: string[];
  asymmetricReturn: boolean;
  asymmetricNodes: string[];
  hasFoldedHops: boolean;
  severedNodes: string[];
  severedEdges: string[];
}

export interface FiveTupleTraceRequest {
  start_node: string;
  start_vrf?: string;
  start_interface?: string;
  src_ip: string;
  dst_ip: string;
  protocol: "tcp" | "udp" | "icmp";
  dst_port: number;
}

function classifyDisposition(raw: string | undefined): HopDisposition {
  const s = (raw ?? "accepted").toLowerCase();
  if (
    s.includes("loop") ||
    s.includes("ttl") ||
    s.includes("mtu") ||
    s.includes("lsp_broken") ||
    s.includes("mplslspbroken")
  ) {
    return "loop";
  }
  if (
    s.includes("deny") ||
    s.includes("denied") ||
    s.includes("drop") ||
    s.includes("no_route") ||
    s.includes("null") ||
    s.includes("blackhole") ||
    s.includes("unreach") ||
    s.includes("block")
  ) {
    return "dropped";
  }
  return "accepted";
}

function isOverlayHop(hop: TraceHopWire): string | null {
  if (hop.vni !== undefined) return `VXLAN VNI ${hop.vni}`;
  if (hop.mpls_action && hop.mpls_action.trim().length > 0) return hop.mpls_action.trim();
  if (hop.mpls_labels && hop.mpls_labels.length > 0) return `MPLS [${hop.mpls_labels.join("/")}]`;
  if (hop.srv6_sids && hop.srv6_sids.length > 0) return `uSID ${hop.srv6_sids[0]}`;
  if (hop.encap && hop.encap.trim().length > 0) return hop.encap.trim();
  return null;
}

function collectHopTransformBadges(
  hop: TraceHopWire,
  direction: "forward" | "return",
  branchIdx: number,
  hopIdx: number,
  nodeIdx: number,
  out: VisualTransformBadge[],
): void {
  const push = (kind: VisualTransformBadge["kind"], text: string) => {
    out.push({ direction, branchIdx, hopIdx, nodeIdx, device: hop.node, kind, text });
  };

  if (hop.mpls_action && hop.mpls_action.trim().length > 0) {
    push("mpls", hop.mpls_action.trim().replace("->", "→"));
  } else if (hop.mpls_labels && hop.mpls_labels.length > 0) {
    push("mpls", `PUSH [${hop.mpls_labels.join(", ")}]`);
  }

  if (hop.srv6_sids && hop.srv6_sids.length > 0) {
    const prefix = hop.srv6_action ? `${hop.srv6_action} ` : "";
    push("srv6", `${prefix}uSID ${hop.srv6_sids[0]}`);
  }

  if (hop.vni !== undefined) {
    push("vxlan", `VXLAN VNI ${hop.vni}`);
  }

  if (hop.nat_pre && hop.nat_post) {
    const crossFamily = hop.nat_pre.includes(":") !== hop.nat_post.includes(":");
    push(
      crossFamily ? "nat64" : "nat",
      crossFamily
        ? `NAT64 ${hop.nat_pre} → ${hop.nat_post}`
        : `NAT ${hop.nat_pre} → ${hop.nat_post}`,
    );
  }

  if (hop.mtu_ok === false || (hop.disposition ?? "").toLowerCase().includes("mtu")) {
    const text =
      hop.wire_packet_bytes !== undefined && hop.effective_mtu !== undefined
        ? `MTU Drop ${hop.wire_packet_bytes}B > ${hop.effective_mtu}B`
        : "MTU Drop";
    push("mtu_drop", text);
  }

  const sec = (hop.security_verdict ?? "").toUpperCase();
  if (sec.includes("MPLS_BYPASSED") || sec.includes("MPLS-BYPASSED")) {
    push("mpls_bypass", "MPLS-BYPASSED");
  } else if (sec.includes("COPP")) {
    push("copp_drop", `COPP-DROP${hop.acl_name ? ` (${hop.acl_name})` : ""}`);
  } else if (sec === "DENY" || sec === "DENIED") {
    push("acl_drop", `ACL Drop${hop.acl_name ? ` (${hop.acl_name})` : ""}`);
  }
}

/**
 * Converts a `TraceResponse` or `ReachabilityAnalyzeResponse` into a coordinated
 * Forward (solid) + Return (dashed cyan/rose) multipath DAG with inline MPLS/SRv6/NAT64/MTU/CoPP badges.
 */
export function buildMultipathDag(
  payload: TracePayloadWire,
  graph: GraphBuffer,
  severedNodes: string[] = [],
  severedEdges: string[] = [],
): MultipathDag {
  const rawForward: TraceBranchWire[] =
    payload.forward_traces && payload.forward_traces.length > 0
      ? payload.forward_traces
      : payload.traces && payload.traces.length > 0
        ? payload.traces
        : payload.hops
          ? [
              {
                hops: payload.hops,
                ...(payload.disposition !== undefined ? { disposition: payload.disposition } : {}),
              },
            ]
          : [];
  const rawReturn: TraceBranchWire[] = payload.return_traces ?? [];

  const forwardNodes = new Set<string>();
  const returnNodes = new Set<string>();
  for (const br of rawForward) {
    for (const h of br.hops ?? []) {
      if (h.node) forwardNodes.add(h.node);
    }
  }
  for (const br of rawReturn) {
    for (const h of br.hops ?? []) {
      if (h.node) returnNodes.add(h.node);
    }
  }
  const asymmetricNodes = [...returnNodes].filter((n) => !forwardNodes.has(n));
  const hasAsymDisp = rawReturn.some((b) =>
    (b.disposition ?? "").toLowerCase().includes("asymmetric"),
  );
  const asymmetricReturn =
    Boolean(payload.asymmetric_return) || asymmetricNodes.length > 0 || hasAsymDisp;

  const segments: VisualPathSegment[] = [];
  const returnSegments: VisualPathSegment[] = [];
  const drops: VisualDropMarker[] = [];
  const badges: VisualHopBadge[] = [];
  const transformBadges: VisualTransformBadge[] = [];
  const traversedSet = new Set<string>();
  let hasFoldedHops = false;

  const branchLetters = "abcdefghijklmnopqrstuvwxyz";

  const projectPass = (
    direction: "forward" | "return",
    branches: TraceBranchWire[],
    targetSegments: VisualPathSegment[],
  ) => {
    const isMultipath = branches.length > 1;
    for (let bIdx = 0; bIdx < branches.length; bIdx++) {
      const branch = branches[bIdx];
      if (!branch) continue;
      const hops = branch.hops ?? [];
      const branchDisp = classifyDisposition(branch.disposition);

      for (let hIdx = 0; hIdx < hops.length; hIdx++) {
        const hop = hops[hIdx];
        if (!hop) continue;
        traversedSet.add(hop.node);
        const anchor = graph.resolveVisualAnchor(hop.node);
        if (!anchor) continue;
        if (anchor.folded) hasFoldedHops = true;

        if (direction === "forward") {
          const suffix =
            isMultipath && hIdx > 0 ? (branchLetters[bIdx % branchLetters.length] ?? "") : "";
          badges.push({
            direction,
            branchIdx: bIdx,
            hopIdx: hIdx,
            badgeText: `${hIdx + 1}${suffix}`,
            nodeIdx: anchor.nodeIndex,
            device: hop.node,
            folded: anchor.folded,
            anchorLabel: anchor.label,
            hop,
          });
        } else if (asymmetricNodes.includes(hop.node)) {
          transformBadges.push({
            direction: "return",
            branchIdx: bIdx,
            hopIdx: hIdx,
            nodeIdx: anchor.nodeIndex,
            device: hop.node,
            kind: "asymmetric",
            text: "⚠ ASYMMETRIC RETURN",
          });
        }

        collectHopTransformBadges(hop, direction, bIdx, hIdx, anchor.nodeIndex, transformBadges);

        const nextHop = hops[hIdx + 1];
        if (nextHop) {
          const nextAnchor = graph.resolveVisualAnchor(nextHop.node);
          if (nextAnchor) {
            if (nextAnchor.folded) hasFoldedHops = true;
            const encap = isOverlayHop(hop);
            targetSegments.push({
              direction,
              branchIdx: bIdx,
              hopIdx: hIdx,
              fromNodeIdx: anchor.nodeIndex,
              toNodeIdx: nextAnchor.nodeIndex,
              fromLabel: anchor.label,
              toLabel: nextAnchor.label,
              fromFolded: anchor.folded,
              toFolded: nextAnchor.folded,
              disposition: encap && branchDisp === "accepted" ? "overlay" : branchDisp,
              isOverlay: encap !== null,
              isAsymmetric: direction === "return" && asymmetricReturn,
              encapLabel: encap,
            });
          }
        } else if (branchDisp === "dropped" || branchDisp === "loop") {
          drops.push({
            direction,
            branchIdx: bIdx,
            hopIdx: hIdx,
            nodeIdx: anchor.nodeIndex,
            device: hop.node,
            reason:
              hop.acl_line ?? hop.acl_name ?? hop.disposition ?? branch.disposition ?? branchDisp,
            disposition: branchDisp,
            folded: anchor.folded,
            anchorLabel: anchor.label,
          });
        }
      }
    }
  };

  projectPass("forward", rawForward, segments);
  projectPass("return", rawReturn, returnSegments);

  return {
    branchCount: rawForward.length,
    returnBranchCount: rawReturn.length,
    segments,
    returnSegments,
    drops,
    badges,
    transformBadges,
    traversedDevices: [...traversedSet],
    asymmetricReturn,
    asymmetricNodes,
    hasFoldedHops,
    severedNodes,
    severedEdges,
  };
}

/** Builds a coordinated dual-canvas `MultipathDag` directly from a `ReachabilityAnalyzeResponse`. */
export function buildAnalyzeDag(
  resp: ReachabilityAnalyzeResponse,
  graph: GraphBuffer,
  severedNodes: string[] = [],
  severedEdges: string[] = [],
): MultipathDag {
  const fwd: RichTraceBranchWire[] =
    resp.forward_traces && resp.forward_traces.length > 0
      ? resp.forward_traces
      : (resp.session_check?.forward_traces ?? []);
  const ret: RichTraceBranchWire[] =
    resp.return_traces && resp.return_traces.length > 0
      ? resp.return_traces
      : (resp.session_check?.return_traces ?? []);

  return buildMultipathDag(
    {
      forward_traces: fwd,
      return_traces: ret,
      ...(resp.asymmetric_return !== undefined
        ? { asymmetric_return: resp.asymmetric_return }
        : {}),
    },
    graph,
    severedNodes,
    severedEdges,
  );
}

/** Builds a 1-click "Isolate Path + 1-Hop Context" topology projection URL. */
export function buildIsolatePathUrl(
  snapshotId: string,
  lens: string,
  traversedDevices: string[],
): string {
  const escaped = traversedDevices.map((d) => d.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const regex = escaped.length > 0 ? `^(${escaped.join("|")})$` : "";
  const params = new URLSearchParams({
    snapshot: snapshotId,
    tab: "topology",
    lens,
    fold: "false",
    node_regex: regex,
  });
  return `/?${params.toString()}`;
}

/** Builds URLSearchParams that pop open transit-cone devices in place (`expand_cohort=transit:...`). */
export function buildTransitUnfoldParams(
  snapshotId: string,
  lens: string,
  traversedDevices: string[],
): URLSearchParams {
  const params = new URLSearchParams({
    snapshot: snapshotId,
    tab: "topology",
    lens,
    expand_cohort: `transit:${traversedDevices.join(",")}`,
  });
  return params;
}

/** Builds a typed 5-tuple `TraceRequest` payload from form fields. */
export function buildFiveTupleRequest(input: {
  startNode: string;
  srcIp: string;
  dstIp: string;
  protocol?: string;
  dstPort?: string | number;
  vrf?: string;
  ingressInterface?: string;
}): FiveTupleTraceRequest {
  const protoRaw = (input.protocol ?? "tcp").toLowerCase();
  const protocol: "tcp" | "udp" | "icmp" =
    protoRaw === "udp" ? "udp" : protoRaw === "icmp" ? "icmp" : "tcp";
  const parsedPort = Number(input.dstPort);
  const dst_port =
    protocol === "icmp"
      ? 0
      : Number.isFinite(parsedPort) && parsedPort >= 1 && parsedPort <= 65535
        ? Math.trunc(parsedPort)
        : 443;

  const req: FiveTupleTraceRequest = {
    start_node: input.startNode.trim(),
    src_ip: input.srcIp.trim(),
    dst_ip: input.dstIp.trim(),
    protocol,
    dst_port,
  };
  if (input.vrf && input.vrf.trim().length > 0) {
    req.start_vrf = input.vrf.trim();
  }
  if (input.ingressInterface && input.ingressInterface.trim().length > 0) {
    req.start_interface = input.ingressInterface.trim();
  }
  return req;
}

const PATH_COLORS: Record<HopDisposition, string> = {
  accepted: "#34d399",
  dropped: "#f87171",
  loop: "#f59e0b",
  overlay: "#c084fc",
};

function returnStrokeColor(seg: VisualPathSegment): string {
  if (seg.disposition === "dropped" || seg.isAsymmetric) return "#fb7185";
  if (seg.disposition === "loop") return "#f59e0b";
  return "#22d3ee";
}

/**
 * Renders the full forward ECMP DAG + dashed cyan/rose return paths + inline badges + severed markers
 * natively inside the Canvas2D render loop.
 */
export function renderPathsOnCanvas2D(
  ctx: CanvasRenderingContext2D,
  dag: MultipathDag,
  graph: GraphBuffer,
  animPhase = 0,
): void {
  if (
    dag.segments.length === 0 &&
    dag.returnSegments.length === 0 &&
    dag.drops.length === 0 &&
    dag.badges.length === 0 &&
    dag.severedNodes.length === 0
  ) {
    return;
  }

  ctx.save();

  // 1. Solid Forward ECMP Segments
  for (const seg of dag.segments) {
    const x1 = graph.x[seg.fromNodeIdx] ?? 0;
    const y1 = graph.y[seg.fromNodeIdx] ?? 0;
    const x2 = graph.x[seg.toNodeIdx] ?? 0;
    const y2 = graph.y[seg.toNodeIdx] ?? 0;
    if (seg.fromNodeIdx === seg.toNodeIdx) continue;

    const mx = (x1 + x2) * 0.5;
    const my = (y1 + y2) * 0.5;
    const dx = x2 - x1;
    const dy = y2 - y1;
    const offset = (seg.branchIdx - (dag.branchCount - 1) * 0.5) * 26;
    const len = Math.hypot(dx, dy) || 1;
    const cx = mx - (dy / len) * offset;
    const cy = my + (dx / len) * offset;

    ctx.beginPath();
    ctx.moveTo(x1, y1);
    ctx.quadraticCurveTo(cx, cy, x2, y2);
    ctx.strokeStyle = PATH_COLORS[seg.disposition];
    ctx.lineWidth = seg.isOverlay ? 3.5 : 4;
    ctx.setLineDash(seg.isOverlay ? [8, 6] : []);
    ctx.stroke();

    const t = (animPhase + seg.hopIdx * 0.17 + seg.branchIdx * 0.11) % 1;
    const inv = 1 - t;
    const px = inv * inv * x1 + 2 * inv * t * cx + t * t * x2;
    const py = inv * inv * y1 + 2 * inv * t * cy + t * t * y2;
    ctx.beginPath();
    ctx.setLineDash([]);
    ctx.fillStyle = "#ffffff";
    ctx.arc(px, py, 4.5, 0, Math.PI * 2);
    ctx.fill();
  }

  // 2. Dashed Cyan / Rose Return Path Arcs (offset opposite forward path so asymmetry jumps out!)
  for (const seg of dag.returnSegments) {
    const x1 = graph.x[seg.fromNodeIdx] ?? 0;
    const y1 = graph.y[seg.fromNodeIdx] ?? 0;
    const x2 = graph.x[seg.toNodeIdx] ?? 0;
    const y2 = graph.y[seg.toNodeIdx] ?? 0;
    if (seg.fromNodeIdx === seg.toNodeIdx) continue;

    const mx = (x1 + x2) * 0.5;
    const my = (y1 + y2) * 0.5;
    const dx = x2 - x1;
    const dy = y2 - y1;
    const offset = -32 - seg.branchIdx * 20;
    const len = Math.hypot(dx, dy) || 1;
    const cx = mx - (dy / len) * offset;
    const cy = my + (dx / len) * offset;

    const color = returnStrokeColor(seg);
    ctx.beginPath();
    ctx.moveTo(x1, y1);
    ctx.quadraticCurveTo(cx, cy, x2, y2);
    ctx.strokeStyle = color;
    ctx.lineWidth = 3.2;
    ctx.setLineDash([9, 6]);
    ctx.stroke();

    const t = (animPhase + seg.hopIdx * 0.19) % 1;
    const inv = 1 - t;
    const px = inv * inv * x1 + 2 * inv * t * cx + t * t * x2;
    const py = inv * inv * y1 + 2 * inv * t * cy + t * t * y2;
    ctx.beginPath();
    ctx.setLineDash([]);
    ctx.fillStyle = color;
    ctx.arc(px, py, 4, 0, Math.PI * 2);
    ctx.fill();
  }

  // 3. Centered numbered hop badges (1, 2a, 2b, 3)
  ctx.setLineDash([]);
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";
  ctx.font = "bold 11px ui-monospace, SFMono-Regular, Menlo, monospace";
  for (const b of dag.badges) {
    const bx = graph.x[b.nodeIdx] ?? 0;
    const by = (graph.y[b.nodeIdx] ?? 0) - (graph.radius[b.nodeIdx] ?? 20) - 10;
    ctx.beginPath();
    ctx.fillStyle = b.folded ? "#6366f1" : "#0ea5e9";
    ctx.arc(bx, by, 10, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = "#ffffff";
    ctx.fillText(b.badgeText, bx, by);
  }

  // 4. Inline MPLS / SRv6 / NAT64 / MTU / CoPP Pill Badges (when roundRect is available)
  if (typeof ctx.roundRect === "function" && dag.transformBadges.length > 0) {
    const perNodeCount = new Map<number, number>();
    ctx.font = "600 9.5px ui-monospace, SFMono-Regular, Menlo, monospace";
    for (const tb of dag.transformBadges.slice(0, 18)) {
      const slot = perNodeCount.get(tb.nodeIdx) ?? 0;
      if (slot >= 2) continue;
      perNodeCount.set(tb.nodeIdx, slot + 1);
      const nx = graph.x[tb.nodeIdx] ?? 0;
      const ny = (graph.y[tb.nodeIdx] ?? 0) + (graph.radius[tb.nodeIdx] ?? 20) + 14 + slot * 16;
      const label = tb.text.length > 26 ? `${tb.text.slice(0, 25)}…` : tb.text;
      const tw =
        (typeof ctx.measureText === "function" ? ctx.measureText(label).width : label.length * 6) +
        10;
      ctx.beginPath();
      ctx.fillStyle =
        tb.kind === "mtu_drop" ||
        tb.kind === "acl_drop" ||
        tb.kind === "copp_drop" ||
        tb.kind === "asymmetric"
          ? "rgba(239, 68, 68, 0.9)"
          : tb.kind === "mpls_bypass"
            ? "rgba(245, 158, 11, 0.9)"
            : "rgba(99, 102, 241, 0.9)";
      ctx.roundRect(nx - tw * 0.5, ny - 7, tw, 14, 5);
      ctx.fill();
      ctx.fillStyle = "#ffffff";
      ctx.fillText(label, nx, ny);
    }
  }

  // 5. Pulsing drop / loop X markers at exact dropping hop
  for (const d of dag.drops) {
    const dx = graph.x[d.nodeIdx] ?? 0;
    const dy = graph.y[d.nodeIdx] ?? 0;
    const pulse = 1 + 0.15 * Math.sin(animPhase * Math.PI * 2);
    ctx.beginPath();
    ctx.fillStyle = PATH_COLORS[d.disposition];
    ctx.arc(dx, dy, 12 * pulse, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = "#ffffff";
    ctx.font = "bold 13px sans-serif";
    ctx.fillText(d.disposition === "loop" ? "↻" : "✕", dx, dy + 0.5);
  }

  // 6. Severed Node Failure Markers (Alt+Click simulated node down)
  for (const nodeId of dag.severedNodes) {
    const anchor = graph.resolveVisualAnchor(nodeId);
    if (!anchor) continue;
    const sx = graph.x[anchor.nodeIndex] ?? 0;
    const sy = graph.y[anchor.nodeIndex] ?? 0;
    ctx.beginPath();
    ctx.fillStyle = "rgba(239, 68, 68, 0.92)";
    ctx.arc(sx + 18, sy - 18, 10, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = "#ffffff";
    ctx.font = "bold 11px sans-serif";
    ctx.fillText("⚡", sx + 18, sy - 17.5);
  }

  ctx.restore();
}

/**
 * Renders the forward + return multipath DAG + severed markers into `#viz-flow-layer`
 * for `<= 120`-node SVG topologies.
 */
export function renderPathsOnSvg(svgRoot: Element, dag: MultipathDag, graph: GraphBuffer): number {
  const ns = "http://www.w3.org/2000/svg";
  let layer = svgRoot.querySelector("#viz-flow-layer");
  if (!layer) {
    layer = svgRoot.ownerDocument.createElementNS(ns, "g");
    layer.setAttribute("id", "viz-flow-layer");
    svgRoot.appendChild(layer);
  }
  layer.innerHTML = "";

  let drawn = 0;

  // 1. Forward segments (solid)
  for (const seg of dag.segments) {
    if (seg.fromNodeIdx === seg.toNodeIdx) continue;
    const x1 = graph.x[seg.fromNodeIdx] ?? 0;
    const y1 = graph.y[seg.fromNodeIdx] ?? 0;
    const x2 = graph.x[seg.toNodeIdx] ?? 0;
    const y2 = graph.y[seg.toNodeIdx] ?? 0;
    const mx = (x1 + x2) * 0.5;
    const my = (y1 + y2) * 0.5;
    const dx = x2 - x1;
    const dy = y2 - y1;
    const offset = (seg.branchIdx - (dag.branchCount - 1) * 0.5) * 24;
    const len = Math.hypot(dx, dy) || 1;
    const cx = mx - (dy / len) * offset;
    const cy = my + (dx / len) * offset;

    const path = svgRoot.ownerDocument.createElementNS(ns, "path");
    path.setAttribute("d", `M ${x1} ${y1} Q ${cx} ${cy} ${x2} ${y2}`);
    path.setAttribute("fill", "none");
    path.setAttribute("stroke", PATH_COLORS[seg.disposition]);
    path.setAttribute("stroke-width", seg.isOverlay ? "3.5" : "4");
    path.setAttribute("data-direction", "forward");
    path.setAttribute("data-branch-idx", String(seg.branchIdx));
    path.setAttribute("data-disposition", seg.disposition);
    if (seg.isOverlay) path.setAttribute("stroke-dasharray", "8 6");
    layer.appendChild(path);
    drawn++;
  }

  // 2. Return segments (dashed cyan / rose)
  for (const seg of dag.returnSegments) {
    if (seg.fromNodeIdx === seg.toNodeIdx) continue;
    const x1 = graph.x[seg.fromNodeIdx] ?? 0;
    const y1 = graph.y[seg.fromNodeIdx] ?? 0;
    const x2 = graph.x[seg.toNodeIdx] ?? 0;
    const y2 = graph.y[seg.toNodeIdx] ?? 0;
    const mx = (x1 + x2) * 0.5;
    const my = (y1 + y2) * 0.5;
    const dx = x2 - x1;
    const dy = y2 - y1;
    const offset = -30 - seg.branchIdx * 18;
    const len = Math.hypot(dx, dy) || 1;
    const cx = mx - (dy / len) * offset;
    const cy = my + (dx / len) * offset;

    const path = svgRoot.ownerDocument.createElementNS(ns, "path");
    path.setAttribute("d", `M ${x1} ${y1} Q ${cx} ${cy} ${x2} ${y2}`);
    path.setAttribute("fill", "none");
    path.setAttribute("stroke", returnStrokeColor(seg));
    path.setAttribute("stroke-width", "3.2");
    path.setAttribute("stroke-dasharray", "9 6");
    path.setAttribute("data-direction", "return");
    path.setAttribute("data-asymmetric", String(seg.isAsymmetric));
    path.setAttribute("data-disposition", seg.disposition);
    layer.appendChild(path);
    drawn++;
  }

  // 3. Drop markers
  for (const drop of dag.drops) {
    const g = svgRoot.ownerDocument.createElementNS(ns, "g");
    g.setAttribute("data-drop-device", drop.device);
    g.setAttribute("data-drop-disposition", drop.disposition);
    const c = svgRoot.ownerDocument.createElementNS(ns, "circle");
    c.setAttribute("cx", String(graph.x[drop.nodeIdx] ?? 0));
    c.setAttribute("cy", String(graph.y[drop.nodeIdx] ?? 0));
    c.setAttribute("r", "12");
    c.setAttribute("fill", PATH_COLORS[drop.disposition]);
    g.appendChild(c);
    layer.appendChild(g);
    drawn++;
  }

  // 4. Severed node failure badges
  for (const nodeId of dag.severedNodes) {
    const anchor = graph.resolveVisualAnchor(nodeId);
    if (!anchor) continue;
    const g = svgRoot.ownerDocument.createElementNS(ns, "g");
    g.setAttribute("data-severed-node", nodeId);
    const c = svgRoot.ownerDocument.createElementNS(ns, "circle");
    c.setAttribute("cx", String((graph.x[anchor.nodeIndex] ?? 0) + 18));
    c.setAttribute("cy", String((graph.y[anchor.nodeIndex] ?? 0) - 18));
    c.setAttribute("r", "10");
    c.setAttribute("fill", "#ef4444");
    g.appendChild(c);
    layer.appendChild(g);
    drawn++;
  }

  return drawn;
}
