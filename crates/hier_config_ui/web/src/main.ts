// Studio Web Entrypoint (Strict TypeScript + Preact + Flatbush Canvas2D + Reachability Studio)
import { h, render } from "preact";
import { computeCappedDpr, GraphBuffer, type WireVisualGraph } from "./canvas/graph_store";
import { filterPaletteItems } from "./components/CommandPalette";
import { initStudioDom } from "./dom";
import * as assertionHelpers from "./flow/assertion_rule";
import * as chromeHelpers from "./flow/chrome";
import { classifyEndpointInput, type LocalNodeSummary } from "./flow/endpoint_omnibox";
import { HopDecisionCard, HopTimelineInspector } from "./flow/hop_inspector";
import * as inferredStateHelpers from "./flow/inferred_state";
import {
  buildAnalyzeDag,
  buildFiveTupleRequest,
  buildIsolatePathUrl,
  buildMultipathDag,
  buildTransitUnfoldParams,
  type MultipathDag,
  renderPathsOnCanvas2D,
  renderPathsOnSvg,
  type TracePayloadWire,
} from "./flow/path_viz";
import { initProvenanceJump } from "./flow/provenance_jump";
import { ReachabilityStudio } from "./flow/ReachabilityStudio";
import * as ribFibHelpers from "./flow/rib_fib";
import {
  AssertionDiagnosisCard,
  buildAssertionSnippet,
  SymbolicExplorer,
} from "./flow/symbolic_explorer";
import type { ComposerMode, ReachabilityAnalyzeResponse, WitnessPacketWire } from "./flow/types";
import {
  collectDynamicWbParams,
  initWorkbench,
  QUESTION_PARAM_SCHEMAS,
  renderDynamicWbParams,
} from "./flow/workbench";
import { deviceModelLru, LruCache, relationshipsLru, studioSignals } from "./state/signals";

declare global {
  interface Window {
    __hcStudio?: {
      version: string;
      GraphBuffer: typeof GraphBuffer;
      LruCache: typeof LruCache;
      computeCappedDpr: typeof computeCappedDpr;
      filterPaletteItems: typeof filterPaletteItems;
      buildMultipathDag: typeof buildMultipathDag;
      buildAnalyzeDag: typeof buildAnalyzeDag;
      buildFiveTupleRequest: typeof buildFiveTupleRequest;
      buildIsolatePathUrl: typeof buildIsolatePathUrl;
      buildTransitUnfoldParams: typeof buildTransitUnfoldParams;
      renderPathsOnCanvas2D: typeof renderPathsOnCanvas2D;
      renderPathsOnSvg: typeof renderPathsOnSvg;
      classifyEndpointInput: typeof classifyEndpointInput;
      buildAssertionSnippet: typeof buildAssertionSnippet;
      ReachabilityStudio: typeof ReachabilityStudio;
      HopDecisionCard: typeof HopDecisionCard;
      HopTimelineInspector: typeof HopTimelineInspector;
      SymbolicExplorer: typeof SymbolicExplorer;
      AssertionDiagnosisCard: typeof AssertionDiagnosisCard;
      signals: typeof studioSignals;
      deviceModelLru: typeof deviceModelLru;
      relationshipsLru: typeof relationshipsLru;
      graphBuffer: GraphBuffer | null;
      handleShiftPickNode: (nodeId: string) => void;
      handleAltSeverNode: (nodeId: string) => void;
      handleAltSeverEdge: (edgeLabel: string) => void;
      syncGraphFromCanvas: (nextWire: WireVisualGraph) => void;
      assertions: typeof assertionHelpers;
      ribFib: typeof ribFibHelpers;
      inferredState: typeof inferredStateHelpers;
      initWorkbench: typeof initWorkbench;
      QUESTION_PARAM_SCHEMAS: typeof QUESTION_PARAM_SCHEMAS;
      renderDynamicWbParams: typeof renderDynamicWbParams;
      collectDynamicWbParams: typeof collectDynamicWbParams;
      chrome: typeof chromeHelpers;
    };
    __hcActiveFlowDag?: MultipathDag | null;
    __hcSwapGraphAjax?: (params: URLSearchParams, pushHistory?: boolean) => Promise<boolean>;
    __hcCanvasRedraw?: () => void;
    __hcFocusNode?: (nodeId: string) => void;
  }
}

let initialGraphBuffer: GraphBuffer | null = null;
let initialLocalNodes: LocalNodeSummary[] = [];
let shiftPickNextSlot: "src" | "dst" = "src";

if (typeof document !== "undefined") {
  const graphEl = document.getElementById("studio-graph-data");
  if (graphEl?.textContent) {
    try {
      const parsed = JSON.parse(graphEl.textContent) as WireVisualGraph | null;
      if (parsed && Array.isArray(parsed.nodes)) {
        initialGraphBuffer = new GraphBuffer(parsed);
        initialLocalNodes = parsed.nodes.map((n) => ({
          id: n.id,
          ...(n.label ? { label: n.label } : {}),
          ...(n.role ? { role: n.role } : {}),
          ...(n.metadata ? { metadata: n.metadata } : {}),
        }));
      }
    } catch {
      // Ignore malformed graph JSON
    }
  }
}

function refreshActiveCanvasOverlay(resp?: ReachabilityAnalyzeResponse | null): void {
  if (typeof window === "undefined" || typeof document === "undefined") return;
  const buf = window.__hcStudio?.graphBuffer;
  if (!buf) return;
  const activeResp =
    resp ?? (studioSignals.activeAnalyzeResponse.value as ReachabilityAnalyzeResponse | null);
  const sevNodes = studioSignals.severedNodes.value;
  const sevEdges = studioSignals.severedEdges.value;
  if (!activeResp && sevNodes.length === 0 && sevEdges.length === 0) {
    window.__hcActiveFlowDag = null;
    window.__hcCanvasRedraw?.();
    return;
  }
  const dag = activeResp
    ? buildAnalyzeDag(activeResp, buf, sevNodes, sevEdges)
    : buildMultipathDag({}, buf, sevNodes, sevEdges);
  window.__hcActiveFlowDag = dag;
  const svg = document.querySelector("#viz-svg-host svg");
  if (svg) renderPathsOnSvg(svg, dag, buf);
  window.__hcCanvasRedraw?.();
}

function handleShiftPickNode(nodeId: string): void {
  if (!nodeId) return;
  if (shiftPickNextSlot === "src") {
    studioSignals.tracePickSource.value = nodeId;
    shiftPickNextSlot = "dst";
  } else {
    studioSignals.tracePickTarget.value = nodeId;
    shiftPickNextSlot = "src";
    const host = document.getElementById("reachability-studio-host");
    host?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }
}

function handleAltSeverNode(nodeId: string): void {
  if (!nodeId) return;
  const cur = studioSignals.severedNodes.value;
  studioSignals.severedNodes.value = cur.includes(nodeId)
    ? cur.filter((x) => x !== nodeId)
    : [...cur, nodeId];
  refreshActiveCanvasOverlay();
}

function handleAltSeverEdge(edgeLabel: string): void {
  if (!edgeLabel) return;
  const cur = studioSignals.severedEdges.value;
  studioSignals.severedEdges.value = cur.includes(edgeLabel)
    ? cur.filter((x) => x !== edgeLabel)
    : [...cur, edgeLabel];
  refreshActiveCanvasOverlay();
}

function syncGraphFromCanvas(nextWire: WireVisualGraph): void {
  if (!window.__hcStudio) return;
  window.__hcStudio.graphBuffer = new GraphBuffer(nextWire);
  refreshActiveCanvasOverlay();
}

if (typeof window !== "undefined") {
  window.__hcStudio = {
    version: "4.0.0-ts",
    GraphBuffer,
    LruCache,
    computeCappedDpr,
    filterPaletteItems,
    buildMultipathDag,
    buildAnalyzeDag,
    buildFiveTupleRequest,
    buildIsolatePathUrl,
    buildTransitUnfoldParams,
    renderPathsOnCanvas2D,
    renderPathsOnSvg,
    classifyEndpointInput,
    buildAssertionSnippet,
    ReachabilityStudio,
    HopDecisionCard,
    HopTimelineInspector,
    SymbolicExplorer,
    AssertionDiagnosisCard,
    signals: studioSignals,
    deviceModelLru,
    relationshipsLru,
    graphBuffer: initialGraphBuffer,
    handleShiftPickNode,
    handleAltSeverNode,
    handleAltSeverEdge,
    syncGraphFromCanvas,
    assertions: assertionHelpers,
    ribFib: ribFibHelpers,
    inferredState: inferredStateHelpers,
    initWorkbench,
    QUESTION_PARAM_SCHEMAS,
    renderDynamicWbParams,
    collectDynamicWbParams,
    chrome: chromeHelpers,
  };
}

// Immediately release duplicate DOM textContent of large embedded graph JSON after legacy bootstrap.
if (typeof document !== "undefined") {
  queueMicrotask(() => {
    const el = document.getElementById("studio-graph-data");
    if (el) el.textContent = "";
  });
}

// Mount Preact Reachability Studio Composer + upgrade legacy trace form & witness replay
if (typeof document !== "undefined" && typeof window !== "undefined") {
  let metaSnap = "";
  let metaLens = "l3_routing";
  const metaEl = document.getElementById("studio-meta-data");
  if (metaEl?.textContent) {
    try {
      const m = JSON.parse(metaEl.textContent) as { snapshot?: string; lens?: string };
      metaSnap = m.snapshot ?? "";
      metaLens = m.lens ?? "l3_routing";
    } catch {
      // Ignore malformed meta
    }
  }

  const urlParams = new URLSearchParams(window.location.search);
  const querySrc = urlParams.get("reach_src") ?? "";
  const queryDst = urlParams.get("reach_dst") ?? "";
  const queryProto = urlParams.get("reach_proto") ?? "tcp";
  const queryPort = Number(urlParams.get("reach_port") ?? "443") || 443;
  const rawMode = urlParams.get("reach_mode") ?? "trace";
  const queryMode: ComposerMode =
    rawMode === "symbolic" || rawMode === "control_plane_session" || rawMode === "what_if"
      ? rawMode
      : "trace";

  // Check for witness replay queued from Assertions tab (`▶ Replay on Topology Canvas`)
  let replayWitness: WitnessPacketWire | null = null;
  try {
    const rawWitness = window.sessionStorage?.getItem("hc_replay_witness");
    if (rawWitness) {
      window.sessionStorage.removeItem("hc_replay_witness");
      replayWitness = JSON.parse(rawWitness) as WitnessPacketWire;
    }
  } catch {
    replayWitness = null;
  }

  const studioHost =
    document.getElementById("reachability-studio-host") ??
    document.getElementById("wb-reachability-studio-host");
  if (studioHost && metaSnap) {
    const deviceOptions = Array.from(
      document.querySelectorAll<HTMLOptionElement>("#topo-nodes option, #studio-nodes option"),
    )
      .map((o) => o.value)
      .filter(Boolean);

    const unfoldTransit = (transitDevices: string[]) => {
      if (transitDevices.length === 0) return;
      const params = buildTransitUnfoldParams(metaSnap, metaLens, transitDevices);
      if (typeof window.__hcSwapGraphAjax === "function") {
        void window.__hcSwapGraphAjax(params, false);
      } else {
        window.location.href = buildIsolatePathUrl(metaSnap, metaLens, transitDevices);
      }
    };

    render(
      h(ReachabilityStudio, {
        snapshotId: metaSnap,
        lens: metaLens,
        devices: deviceOptions,
        localNodes: initialLocalNodes,
        initialMode: queryMode,
        initialSrc: replayWitness?.src_ip ?? replayWitness?.src_node ?? querySrc,
        initialDst: replayWitness?.dst_ip ?? queryDst,
        initialProtocol: replayWitness?.protocol ?? queryProto,
        initialDstPort: replayWitness?.dst_port ?? queryPort,
        onAnalyzeComplete: (resp) => {
          refreshActiveCanvasOverlay(resp);
          const dag = window.__hcActiveFlowDag;
          if (
            dag?.hasFoldedHops &&
            dag.traversedDevices.length > 0 &&
            typeof window.__hcSwapGraphAjax === "function"
          ) {
            unfoldTransit(dag.traversedDevices);
          }
        },
        onFocusNode: (nodeId) => window.__hcFocusNode?.(nodeId),
        onUnfoldTransit: unfoldTransit,
      }),
      studioHost,
    );

    if (replayWitness?.hops && replayWitness.hops.length > 0) {
      const synthetic: ReachabilityAnalyzeResponse = {
        mode: "trace",
        accepted: false,
        epistemic_verdict: "proven",
        forward_traces: [{ disposition: "DENIED", hops: replayWitness.hops }],
      };
      studioSignals.activeAnalyzeResponse.value = synthetic;
      refreshActiveCanvasOverlay(synthetic);
    }
  }

  const traceForm = document.getElementById("studio-trace-form") as HTMLFormElement | null;
  if (traceForm) {
    traceForm.addEventListener("submit", () => {
      const fd = new FormData(traceForm);
      const req = buildFiveTupleRequest({
        startNode: String(fd.get("trace_src_node") ?? ""),
        srcIp: String(fd.get("trace_src_ip") ?? ""),
        dstIp: String(fd.get("trace_dst_ip") ?? ""),
        protocol: String(fd.get("trace_protocol") ?? "tcp"),
        dstPort: String(fd.get("trace_dst_port") ?? "443"),
        vrf: String(fd.get("trace_vrf") ?? ""),
      });
      studioSignals.activeTracePayload.value = req;
    });
  }

  const traceEl = document.getElementById("studio-trace-data");
  let traceData: TracePayloadWire | null = null;
  if (traceEl?.textContent) {
    try {
      traceData = JSON.parse(traceEl.textContent) as TracePayloadWire | null;
    } catch {
      traceData = null;
    }
  }
  if (traceData && initialGraphBuffer) {
    const dag = buildMultipathDag(traceData, initialGraphBuffer);
    window.__hcActiveFlowDag = dag;
    const svg = document.querySelector("#viz-svg-host svg");
    if (svg) renderPathsOnSvg(svg, dag, initialGraphBuffer);
  }

  initStudioDom();
  initProvenanceJump();
}
