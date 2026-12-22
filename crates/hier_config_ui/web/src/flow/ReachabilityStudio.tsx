import { useEffect, useMemo, useState } from "preact/hooks";
import { studioSignals } from "../state/signals";
import {
  classifyEndpointInput,
  fetchResolvedEndpoint,
  type LocalNodeSummary,
} from "./endpoint_omnibox";
import { HopTimelineInspector } from "./hop_inspector";
import {
  DeviceTypeaheadPicker,
  INTENT_OPTIONS,
  IP_FAMILY_OPTION_TOOLTIPS,
  IP_FAMILY_TOOLTIP,
  MODE_DESCRIPTIONS,
  PROTOCOL_OPTIONS,
  STAGE_SNAPSHOT_TOOLTIP,
  TcpFlagsPicker,
  validatePortSpec,
} from "./reachability_pickers";
import { SymbolicExplorer } from "./symbolic_explorer";
import {
  type BgpPeerCandidate,
  COMPOSER_MODES,
  type ComposerMode,
  type IpFamilyChoice,
  type ReachabilityAnalyzeRequest,
  type ReachabilityAnalyzeResponse,
  type ReachabilityIntent,
  type ResolveEndpointResponse,
  SERVICE_PRESETS,
  type WitnessPacketWire,
} from "./types";

export interface ReachabilityStudioProps {
  snapshotId: string;
  lens: string;
  devices?: string[];
  localNodes?: LocalNodeSummary[];
  initialMode?: ComposerMode;
  initialSrc?: string;
  initialDst?: string;
  initialProtocol?: string;
  initialDstPort?: number;
  initialSeveredNodes?: string[];
  initialSeveredEdges?: string[];
  onAnalyzeComplete?: (resp: ReachabilityAnalyzeResponse, req: ReachabilityAnalyzeRequest) => void;
  onFocusNode?: (nodeId: string) => void;
  onUnfoldTransit?: (devices: string[]) => void;
  onOpenProvenance?: (device: string, aclName?: string, aclLine?: string) => void;
}

function parseLabelStack(raw: string): number[] {
  return raw
    .split(/[,\s/]+/)
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isFinite(n) && n >= 0 && n <= 1048575)
    .map((n) => Math.trunc(n));
}

const EMPTY_STRINGS: string[] = [];
const EMPTY_LOCAL_NODES: LocalNodeSummary[] = [];

const TRACE_URL_PARAMS = [
  "reach_src",
  "reach_dst",
  "reach_mode",
  "trace_src",
  "trace_dst",
  "trace_mode",
  "trace_src_node",
  "trace_src_ip",
  "trace_dst_ip",
] as const;

function hasTraceUrlParams(): boolean {
  if (typeof window === "undefined") return false;
  const params = new URLSearchParams(window.location.search);
  return TRACE_URL_PARAMS.some((k) => {
    const v = params.get(k);
    return v !== null && v.trim().length > 0;
  });
}

/**
 * Unified Reachability & Path Studio Top Composer + Coordinated Results Panel.
 * Implements all 10 operational workflows across Concrete Trace, Symbolic BDD Proof,
 * Control-Plane BGP Session Check, and Failure / What-If Diff.
 */
export function ReachabilityStudio({
  snapshotId,
  lens,
  devices = EMPTY_STRINGS,
  localNodes = EMPTY_LOCAL_NODES,
  initialMode = "trace",
  initialSrc = "",
  initialDst = "",
  initialProtocol = "tcp",
  initialDstPort = 443,
  initialSeveredNodes = EMPTY_STRINGS,
  initialSeveredEdges = EMPTY_STRINGS,
  onAnalyzeComplete,
  onFocusNode,
  onUnfoldTransit,
  onOpenProvenance,
}: ReachabilityStudioProps) {
  const [mode, setMode] = useState<ComposerMode>(initialMode);
  const [src, setSrc] = useState<string>(initialSrc);
  const [dst, setDst] = useState<string>(initialDst);
  const [ipVersion, setIpVersion] = useState<IpFamilyChoice>("dual");
  const [activePresetId, setActivePresetId] = useState<string | null>(() => {
    if (initialMode === "control_plane_session") return "bgp";
    if (initialProtocol === "tcp" && initialDstPort === 443) return "https";
    return null;
  });

  // Header & Encap Controls
  const [protocols, setProtocols] = useState<string[]>(() =>
    initialMode === "control_plane_session" ? ["tcp"] : [initialProtocol],
  );
  const [srcPort, setSrcPort] = useState<string>("");
  const [dstPort, setDstPort] = useState<string>(() =>
    initialMode === "control_plane_session" ? "179" : String(initialDstPort),
  );
  const [tcpFlags, setTcpFlags] = useState<string[]>([]);
  const [ttl, setTtl] = useState<string>(() =>
    initialMode === "control_plane_session" ? "255" : "64",
  );
  const [dscp, setDscp] = useState<string>("0");
  const [icmpType, setIcmpType] = useState<string>("");
  const [icmpCode, setIcmpCode] = useState<string>("");
  const [mplsStackRaw, setMplsStackRaw] = useState<string>("");
  const [packetSize, setPacketSize] = useState<string>(() =>
    String([300, 5].reduce((a, b) => a * b, 1)),
  );
  const [dfBit, setDfBit] = useState<boolean>(false);
  const [showCustomHeaders, setShowCustomHeaders] = useState<boolean>(false);

  // Modifiers, Waypoints & Simulated Failures
  const [bidirectional, setBidirectional] = useState<boolean>(true);
  const [checkIpv6Pmtud, setCheckIpv6Pmtud] = useState<boolean>(false);
  const [ignoreFilters, setIgnoreFilters] = useState<boolean>(false);
  const [intent, setIntent] = useState<ReachabilityIntent>(() =>
    initialMode === "control_plane_session" ? "session_must_establish" : "explore",
  );
  const [mustTraverse, setMustTraverse] = useState<string[]>([]);
  const [mustAvoid, setMustAvoid] = useState<string[]>([]);
  const [severedNodes, setSeveredNodes] = useState<string[]>(initialSeveredNodes);
  const [severedEdges, setSeveredEdges] = useState<string[]>(initialSeveredEdges);
  const [stageId, setStageId] = useState<string>("");

  // Live Omnibox Resolution & BGP Peers
  const [srcResolved, setSrcResolved] = useState<ResolveEndpointResponse | null>(null);
  const [dstResolved, setDstResolved] = useState<ResolveEndpointResponse | null>(null);
  const [bgpPeers, setBgpPeers] = useState<BgpPeerCandidate[]>([]);

  // Execution State
  const [running, setRunning] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [lastRequest, setLastRequest] = useState<ReachabilityAnalyzeRequest | null>(null);
  const [response, setResponse] = useState<ReachabilityAnalyzeResponse | null>(null);
  const [expanded, setExpanded] = useState<boolean>(
    () =>
      Boolean(initialSrc.trim()) ||
      Boolean(initialDst.trim()) ||
      initialMode !== "trace" ||
      initialSeveredNodes.length > 0 ||
      initialSeveredEdges.length > 0 ||
      studioSignals.activeAnalyzeResponse.value !== null ||
      hasTraceUrlParams(),
  );

  const mergedLocalNodes = useMemo<LocalNodeSummary[]>(
    () => (localNodes.length > 0 ? localNodes : devices.map((id) => ({ id }))),
    [localNodes, devices],
  );
  const pickerDevices = useMemo<string[]>(
    () => (devices.length > 0 ? devices : localNodes.map((n) => n.id)),
    [devices, localNodes],
  );
  const srcHasDualFamily =
    Boolean(srcResolved?.ip_families.includes("ipv4")) &&
    Boolean(srcResolved?.ip_families.includes("ipv6"));

  const isConcreteTrace = mode === "trace";
  const isSymbolic = mode === "symbolic";
  const isControlPlane = mode === "control_plane_session";
  const isWhatIf = mode === "what_if";
  const showConcreteOnlyFields = isConcreteTrace || isWhatIf;

  const primaryProto = protocols.length === 0 ? "any" : (protocols[0] ?? "any").toLowerCase();
  const supportsPorts = primaryProto === "tcp" || primaryProto === "udp";
  const isTcp = primaryProto === "tcp";
  const dstPortError = supportsPorts ? validatePortSpec(dstPort, isSymbolic) : null;
  const srcPortError = supportsPorts ? validatePortSpec(srcPort, isSymbolic) : null;
  const activeModeMeta = COMPOSER_MODES.find((m) => m.id === mode) ?? COMPOSER_MODES[0];
  const activeIntentOption =
    INTENT_OPTIONS.find((opt) => opt.value === intent) ?? INTENT_OPTIONS[0];

  // Sync Shift+Click (`tracePickSource` / `tracePickTarget`), Alt+Click (`severedNodes` / `severedEdges`),
  // active trace response, and custom `reachability:*` DOM events — auto-expanding on any external trigger.
  useEffect(() => {
    const unsubSrc = studioSignals.tracePickSource.subscribe((picked) => {
      if (picked) {
        setSrc(picked);
        setExpanded(true);
      }
    });
    const unsubDst = studioSignals.tracePickTarget.subscribe((picked) => {
      if (picked) {
        setDst(picked);
        setExpanded(true);
      }
    });
    const unsubNodes = studioSignals.severedNodes.subscribe((nodes) => {
      if (nodes.length > 0 || initialSeveredNodes.length === 0) {
        setSeveredNodes(nodes);
      }
      if (nodes.length > 0) setExpanded(true);
    });
    const unsubEdges = studioSignals.severedEdges.subscribe((edges) => {
      if (edges.length > 0 || initialSeveredEdges.length === 0) {
        setSeveredEdges(edges);
      }
      if (edges.length > 0) setExpanded(true);
    });
    const unsubResp = studioSignals.activeAnalyzeResponse.subscribe((resp) => {
      if (resp) {
        setResponse(resp as ReachabilityAnalyzeResponse);
        setExpanded(true);
      }
    });
    const onExternalOpen = (ev: Event) => {
      const detail = (ev as CustomEvent<{ src?: string; dst?: string; mode?: ComposerMode }>)
        .detail;
      if (detail?.src) setSrc(detail.src);
      if (detail?.dst) setDst(detail.dst);
      if (detail?.mode) setMode(detail.mode);
      setExpanded(true);
    };
    if (typeof window !== "undefined") {
      window.addEventListener("reachability:open", onExternalOpen);
      window.addEventListener("reachability:trace", onExternalOpen);
    }
    return () => {
      unsubSrc();
      unsubDst();
      unsubNodes();
      unsubEdges();
      unsubResp();
      if (typeof window !== "undefined") {
        window.removeEventListener("reachability:open", onExternalOpen);
        window.removeEventListener("reachability:trace", onExternalOpen);
      }
    };
  }, [initialSeveredEdges.length, initialSeveredNodes.length]);

  // Debounced live endpoint resolution for `From` (`src`) + BGP peer auto-population
  useEffect(() => {
    if (!src.trim()) {
      setSrcResolved(null);
      setBgpPeers([]);
      return;
    }
    const ctrl = new AbortController();
    const timer = setTimeout(() => {
      void fetchResolvedEndpoint(snapshotId, src, "src", mergedLocalNodes, ctrl.signal).then(
        (res) => {
          setSrcResolved(res);
          setBgpPeers(res.bgp_peers ?? []);
          if (res.ip_families.includes("ipv4") && res.ip_families.includes("ipv6")) {
            setIpVersion("dual");
          }
        },
      );
    }, 180);
    return () => {
      clearTimeout(timer);
      ctrl.abort();
    };
  }, [src, snapshotId, mergedLocalNodes]);

  // Debounced live endpoint resolution for `To` (`dst`)
  useEffect(() => {
    if (!dst.trim()) {
      setDstResolved(null);
      return;
    }
    const ctrl = new AbortController();
    const timer = setTimeout(() => {
      void fetchResolvedEndpoint(snapshotId, dst, "dst", mergedLocalNodes, ctrl.signal).then(
        (res) => {
          setDstResolved(res);
          if (
            srcHasDualFamily &&
            res.ip_families.includes("ipv6") &&
            res.ip_families.includes("ipv4")
          ) {
            setIpVersion("dual");
          }
        },
      );
    }, 180);
    return () => {
      clearTimeout(timer);
      ctrl.abort();
    };
  }, [dst, snapshotId, mergedLocalNodes, srcHasDualFamily]);

  const applyServicePreset = (presetId: string) => {
    const p = SERVICE_PRESETS.find((x) => x.id === presetId);
    if (!p) return;
    setActivePresetId(p.id);
    setProtocols([...p.protocols]);
    setSrcPort("");
    setDstPort(p.dstPort !== undefined ? String(p.dstPort) : "");
    setTcpFlags([]);
    setDscp(p.dscp !== undefined ? String(p.dscp) : "0");
    setTtl(p.ttl !== undefined ? String(p.ttl) : "64");
    setIcmpType(p.icmpType !== undefined ? String(p.icmpType) : "");
    setIcmpCode(p.icmpCode !== undefined ? String(p.icmpCode) : "");
    if (p.ipVersion) setIpVersion(p.ipVersion);
    if (p.packetSizeBytes !== undefined) setPacketSize(String(p.packetSizeBytes));
    if (p.dfBit !== undefined) setDfBit(p.dfBit);
    if (p.checkIpv6Pmtud !== undefined) setCheckIpv6Pmtud(p.checkIpv6Pmtud);
  };

  const handleProtocolChange = (nextProto: string) => {
    setActivePresetId(null);
    if (nextProto === "any") {
      setProtocols([]);
    } else {
      setProtocols([nextProto]);
    }
    if (nextProto !== "tcp" && nextProto !== "udp") {
      setDstPort("");
      setSrcPort("");
    }
    if (nextProto !== "tcp") {
      setTcpFlags([]);
    }
  };

  const handleToggleTcpFlag = (flag: string) => {
    setActivePresetId(null);
    setTcpFlags((prev) => (prev.includes(flag) ? prev.filter((f) => f !== flag) : [...prev, flag]));
  };

  const handleAddSimulateDown = (raw: string) => {
    const val = raw.trim();
    if (!val) return;
    if (val.includes("↔") || val.includes("<->") || val.includes(":")) {
      const next = [...new Set([...severedEdges, val])];
      setSeveredEdges(next);
      studioSignals.severedEdges.value = next;
    } else {
      const next = [...new Set([...severedNodes, val])];
      setSeveredNodes(next);
      studioSignals.severedNodes.value = next;
    }
  };

  const buildRequest = (
    override?: Partial<ReachabilityAnalyzeRequest>,
  ): ReachabilityAnalyzeRequest => {
    const srcParsed = classifyEndpointInput(src);
    const dstParsed = classifyEndpointInput(dst);
    const isCohortPair =
      mode === "symbolic" &&
      (srcParsed.kind === "regex_or_glob" ||
        dstParsed.kind === "regex_or_glob" ||
        srcParsed.kind === "vrf" ||
        dstParsed.kind === "vrf");
    const apiMode =
      mode === "control_plane_session"
        ? "control_plane_session"
        : mode === "symbolic"
          ? isCohortPair
            ? "matrix"
            : "symbolic"
          : "trace";

    const mplsLabels = parseLabelStack(mplsStackRaw);
    const parsedDstPort = supportsPorts && dstPort.trim() ? Number(dstPort.trim()) : undefined;
    const parsedSrcPort = supportsPorts && srcPort.trim() ? Number(srcPort.trim()) : undefined;
    const parsedTtl = ttl.trim() ? Number(ttl.trim()) : undefined;
    const parsedDscp = dscp.trim() ? Number(dscp.trim()) : undefined;
    const parsedPktSize =
      showConcreteOnlyFields && packetSize.trim() ? Number(packetSize.trim()) : undefined;
    const parsedIcmpType = icmpType.trim() ? Number(icmpType.trim()) : undefined;
    const parsedIcmpCode = icmpCode.trim() ? Number(icmpCode.trim()) : undefined;
    const flags = isTcp ? tcpFlags : [];

    const req: ReachabilityAnalyzeRequest = {
      mode: apiMode,
      src: src.trim(),
      dst: dst.trim(),
      ip_version: ipVersion,
      ...(protocols.length > 0 ? { protocols } : {}),
      ...(supportsPorts && parsedSrcPort !== undefined && Number.isFinite(parsedSrcPort)
        ? { src_ports: [parsedSrcPort] }
        : supportsPorts && srcPort.trim()
          ? { src_ports: [srcPort.trim()] }
          : {}),
      ...(supportsPorts && parsedDstPort !== undefined && Number.isFinite(parsedDstPort)
        ? { dst_ports: [parsedDstPort] }
        : supportsPorts && dstPort.trim()
          ? { dst_ports: [dstPort.trim()] }
          : {}),
      ...(parsedDscp !== undefined && parsedDscp > 0 ? { dscp: parsedDscp } : {}),
      ...(flags.length > 0 ? { tcp_flags: flags } : {}),
      ...(parsedIcmpType !== undefined ? { icmp_type: parsedIcmpType } : {}),
      ...(parsedIcmpCode !== undefined ? { icmp_code: parsedIcmpCode } : {}),
      ...(parsedTtl !== undefined && Number.isFinite(parsedTtl) ? { ttl: parsedTtl } : {}),
      ...(mplsLabels.length > 0 ? { mpls_label_stack: mplsLabels } : {}),
      ...(parsedPktSize !== undefined && Number.isFinite(parsedPktSize)
        ? { packet_size_bytes: parsedPktSize }
        : {}),
      ...(showConcreteOnlyFields && dfBit ? { df_bit: true } : {}),
      bidirectional,
      stateful_firewall: true,
      ...(showConcreteOnlyFields && checkIpv6Pmtud ? { check_ipv6_pmtud: true } : {}),
      ...(ignoreFilters ? { ignore_filters: true } : {}),
      ...(mustTraverse.length > 0 || mustAvoid.length > 0
        ? {
            path_constraints: {
              required_transit: mustTraverse,
              forbidden_transit: mustAvoid,
            },
          }
        : {}),
      ...(mode === "what_if" || severedNodes.length > 0 || severedEdges.length > 0 || stageId.trim()
        ? {
            what_if: {
              ...(stageId.trim() ? { stage_id: stageId.trim() } : {}),
              fail_nodes: severedNodes,
              fail_edges: severedEdges,
            },
          }
        : {}),
      intent,
      ...override,
    };
    return req;
  };

  const executeAnalysis = async (override?: Partial<ReachabilityAnalyzeRequest>) => {
    if (!override && (dstPortError || srcPortError)) {
      setErrorMsg(dstPortError ?? srcPortError);
      return;
    }
    const req = buildRequest(override);
    if (!(req.src && req.dst)) {
      setErrorMsg("Enter both From and To endpoints (or Shift+Click two devices on the canvas).");
      return;
    }
    setErrorMsg(null);
    setRunning(true);
    setLastRequest(req);
    try {
      const url = `/api/v1/snapshots/${encodeURIComponent(snapshotId)}/reachability/analyze`;
      const res = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(req),
      });
      if (res.status === 404) {
        // Fallback to legacy `/trace` when running against an older server build
        const startNode =
          srcResolved?.resolved[0]?.node ?? classifyEndpointInput(req.src).scopeNode ?? req.src;
        const srcIp = srcResolved?.resolved[0]?.ipv4?.[0] ?? req.src;
        const dstIp = dstResolved?.resolved[0]?.ipv4?.[0] ?? req.dst;
        const fallbackRes = await fetch(
          `/api/v1/snapshots/${encodeURIComponent(snapshotId)}/trace`,
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              start_node: startNode,
              src_ip: srcIp,
              dst_ip: dstIp,
              protocol: req.protocols?.[0] ?? "tcp",
              dst_port: Number(req.dst_ports?.[0] ?? 443),
            }),
          },
        );
        if (!fallbackRes.ok) throw new Error(`HTTP ${fallbackRes.status}`);
        const legacy = (await fallbackRes.json()) as {
          accepted: boolean;
          epistemic_verdict: string;
          traces?: ReachabilityAnalyzeResponse["forward_traces"];
        };
        const adapted: ReachabilityAnalyzeResponse = {
          mode: req.mode,
          accepted: Boolean(legacy.accepted),
          epistemic_verdict: legacy.epistemic_verdict ?? "proven",
          ...(legacy.traces ? { forward_traces: legacy.traces } : {}),
        };
        setResponse(adapted);
        studioSignals.activeAnalyzeResponse.value = adapted;
        onAnalyzeComplete?.(adapted, req);
        return;
      }
      if (!res.ok) {
        const bodyTxt = await res.text();
        throw new Error(bodyTxt || `HTTP ${res.status}`);
      }
      const data = (await res.json()) as ReachabilityAnalyzeResponse;
      setResponse(data);
      studioSignals.activeAnalyzeResponse.value = data;
      onAnalyzeComplete?.(data, req);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
    }
  };

  const handleTraceWitness = (w: WitnessPacketWire) => {
    const nextSrc = w.src_ip ?? w.src_node ?? src;
    const nextDst = w.dst_ip ?? dst;
    setMode("trace");
    setSrc(nextSrc);
    setDst(nextDst);
    if (w.protocol) setProtocols([w.protocol]);
    if (w.dst_port !== undefined) setDstPort(String(w.dst_port));
    void executeAnalysis({
      mode: "trace",
      src: nextSrc,
      dst: nextDst,
      ...(w.protocol ? { protocols: [w.protocol] } : {}),
      ...(w.dst_port !== undefined ? { dst_ports: [w.dst_port] } : {}),
    });
  };

  const removeSeveredNode = (n: string) => {
    const next = severedNodes.filter((x) => x !== n);
    setSeveredNodes(next);
    studioSignals.severedNodes.value = next;
  };

  const removeSeveredEdge = (e: string) => {
    const next = severedEdges.filter((x) => x !== e);
    setSeveredEdges(next);
    studioSignals.severedEdges.value = next;
  };

  const srcSpec = classifyEndpointInput(src);
  const dstSpec = classifyEndpointInput(dst);

  if (!expanded) {
    const hasSummary = Boolean(
      src.trim() ||
        dst.trim() ||
        severedNodes.length > 0 ||
        severedEdges.length > 0 ||
        response !== null,
    );
    const summaryText =
      src.trim() && dst.trim()
        ? `${src.trim()} → ${dst.trim()}`
        : src.trim() ||
          dst.trim() ||
          (response ? "Trace result ready" : "What-If constraints active");
    return (
      <div class="reach-studio-box is-collapsed" data-testid="reachability-studio">
        <div class="reach-collapsed-bar">
          <button
            type="button"
            class="btn-ghost btn-sm"
            data-testid="reach-studio-toggle"
            aria-expanded={false}
            aria-controls="reach-studio-body"
            onClick={() => setExpanded(true)}
          >
            ⚡ Path Tracing &amp; Verification ▸
          </button>
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
            {hasSummary ? (
              <span class="pill pill-accent mono" style="font-size:10.5px;">
                {summaryText}
              </span>
            ) : null}
            <span class="reach-collapsed-hint">
              Shift+Click two devices to trace · Alt+Click to simulate down
            </span>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div class="reach-studio-box" data-testid="reachability-studio">
      {/* Row 1: 4 Operational Mode Pills + Intent Selector + Collapse Toggle */}
      <div class="reach-mode-row">
        <div class="lens-bar" role="tablist" aria-label="Reachability Mode">
          {COMPOSER_MODES.map((m) => (
            <button
              key={m.id}
              type="button"
              role="tab"
              aria-selected={mode === m.id}
              data-testid={`reach-mode-${m.id}`}
              class={mode === m.id ? "lens-pill active" : "lens-pill"}
              title={MODE_DESCRIPTIONS[m.id]}
              onClick={() => {
                setMode(m.id);
                if (m.id === "control_plane_session") {
                  applyServicePreset("bgp");
                  setIntent("session_must_establish");
                }
              }}
            >
              <span>{m.icon}</span>
              <span>{m.label}</span>
            </button>
          ))}
        </div>

        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
          <select
            aria-label="IP Family"
            data-testid="reach-ip-family-select"
            title={IP_FAMILY_TOOLTIP}
            value={ipVersion}
            onChange={(e) =>
              setIpVersion((e.currentTarget as HTMLSelectElement).value as IpFamilyChoice)
            }
          >
            <option value="dual" title={IP_FAMILY_OPTION_TOOLTIPS.dual}>
              Dual-Stack (IPv4 + IPv6)
            </option>
            <option value="v4" title={IP_FAMILY_OPTION_TOOLTIPS.v4}>
              IPv4 Only
            </option>
            <option value="v6" title={IP_FAMILY_OPTION_TOOLTIPS.v6}>
              IPv6 Only
            </option>
          </select>
          <select
            aria-label="Verification Intent"
            data-testid="reach-intent-select"
            title={`${activeIntentOption?.description ?? ""} (Modes: Explore, Must Reach, Must Isolate, Session Must Establish)`}
            value={intent}
            onChange={(e) =>
              setIntent((e.currentTarget as HTMLSelectElement).value as ReachabilityIntent)
            }
          >
            {INTENT_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value} title={opt.description}>
                {opt.label}
              </option>
            ))}
          </select>
          <button
            type="button"
            class="btn-ghost btn-sm"
            data-testid="reach-studio-toggle"
            aria-expanded={true}
            aria-controls="reach-studio-body"
            title="Collapse Path Tracing & Verification"
            onClick={() => setExpanded(false)}
          >
            Hide ✕
          </button>
        </div>
      </div>

      {/* Inline 1-line mode description */}
      <div
        class="muted"
        data-testid="reach-mode-hint"
        style="font-size:11.5px;line-height:1.35;padding:0 2px;"
      >
        <strong>
          {activeModeMeta?.icon} {activeModeMeta?.label}:
        </strong>{" "}
        {MODE_DESCRIPTIONS[mode]}
      </div>

      <div
        id="reach-studio-body"
        data-testid="reach-studio-body"
        style="display:flex;flex-direction:column;gap:8px;"
      >
        {/* Row 2: Smart From & To Omniboxes + Run Button */}
        <form
          class="reach-omnibox-row"
          onSubmit={(ev) => {
            ev.preventDefault();
            void executeAnalysis();
          }}
        >
          {/* FROM Omnibox */}
          <div class="reach-omni-field">
            <div class="nq-label-row">
              <label htmlFor="reach-src-omnibox">From (Source)</label>
              <span class="pill mono" style="padding:1px 7px;font-size:10.5px;">
                {srcSpec.badgeLabel}
              </span>
            </div>
            <input
              id="reach-src-omnibox"
              type="text"
              class="mono"
              data-testid="reach-src-omnibox"
              list="topo-nodes"
              value={src}
              placeholder="10.42.10.25 · 2001:db8::1 · fe80::1%Eth1 · ^dc-pci-.* · @vrf:CDE"
              onInput={(e) => setSrc((e.currentTarget as HTMLInputElement).value)}
            />
            {srcResolved &&
            (srcResolved.resolved.length > 0 || srcResolved.ambiguities.length > 0) ? (
              <div class="sv-chips" style="margin-top:4px;">
                {srcResolved.resolved.slice(0, 3).map((r, i) => (
                  <span key={i} class="pill pill-accent mono" style="font-size:10.5px;">
                    {r.node}
                    {r.interface ? `[${r.interface}]` : ""}
                    {r.vrf ? ` · VRF ${r.vrf}` : ""}
                    {r.gateway_role ? ` (${r.gateway_role})` : ""}
                  </span>
                ))}
                {srcResolved.ambiguities.map((amb, i) => (
                  <span key={`a-${i}`} class="pill pill-warn" style="font-size:10.5px;">
                    ⚠ {amb}
                  </span>
                ))}
              </div>
            ) : null}
          </div>

          <button
            type="button"
            class="btn-ghost btn-sm"
            title="Swap Source and Destination"
            style="align-self:center;margin-top:16px;"
            onClick={() => {
              const prevSrc = src;
              setSrc(dst);
              setDst(prevSrc);
            }}
          >
            ⇄
          </button>

          {/* TO Omnibox (+ BGP Peer Picker in Control-Plane Session Mode) */}
          <div class="reach-omni-field">
            <div class="nq-label-row">
              <label htmlFor="reach-dst-omnibox">
                {mode === "control_plane_session"
                  ? "To (Hypothetical or Configured BGP Peer)"
                  : "To (Destination)"}
              </label>
              <span class="pill mono" style="padding:1px 7px;font-size:10.5px;">
                {dstSpec.badgeLabel}
              </span>
            </div>
            <input
              id="reach-dst-omnibox"
              type="text"
              class="mono"
              data-testid="reach-dst-omnibox"
              list="topo-nodes"
              value={dst}
              placeholder={
                mode === "control_plane_session"
                  ? "Select configured peer below or enter hypothetical peer IP / hostname..."
                  : "198.51.100.50 · 2001:db8:100::50 · fe80::2%Eth1 · Guest_WiFi"
              }
              onInput={(e) => setDst((e.currentTarget as HTMLInputElement).value)}
            />
            {mode === "control_plane_session" ? (
              <div class="sv-chips" style="margin-top:4px;">
                {bgpPeers.length > 0 ? (
                  bgpPeers.slice(0, 6).map((p, idx) => (
                    <button
                      key={idx}
                      type="button"
                      class="drill-chip mono"
                      onClick={() => setDst(p.remote_node ?? p.peer_ip)}
                    >
                      🤝 {p.remote_node ? `${p.remote_node} (${p.peer_ip})` : p.peer_ip}
                      {p.remote_as ? ` · AS${p.remote_as}` : ""}
                      {p.ebgp_multihop && p.ebgp_multihop > 1 ? ` · MH=${p.ebgp_multihop}` : ""}
                    </button>
                  ))
                ) : (
                  <span class="muted" style="font-size:11px;">
                    Pick a device in From to list configured BGP neighbors, or type any peer IP to
                    test a hypothetical session.
                  </span>
                )}
              </div>
            ) : dstResolved &&
              (dstResolved.resolved.length > 0 || dstResolved.ambiguities.length > 0) ? (
              <div class="sv-chips" style="margin-top:4px;">
                {dstResolved.resolved.slice(0, 3).map((r, i) => (
                  <span key={i} class="pill pill-accent mono" style="font-size:10.5px;">
                    {r.node}
                    {r.interface ? `[${r.interface}]` : ""}
                    {r.vrf ? ` · VRF ${r.vrf}` : ""}
                  </span>
                ))}
                {dstResolved.ambiguities.map((amb, i) => (
                  <span key={`a-${i}`} class="pill pill-warn" style="font-size:10.5px;">
                    ⚠ {amb}
                  </span>
                ))}
              </div>
            ) : null}
          </div>

          <button
            type="submit"
            class="btn"
            data-testid="reach-analyze-btn"
            disabled={running}
            style="align-self:center;margin-top:16px;padding:8px 16px;"
          >
            {running
              ? "Analyzing..."
              : mode === "symbolic"
                ? "🛡 Prove All Packets"
                : mode === "control_plane_session"
                  ? "🤝 Verify Session"
                  : mode === "what_if"
                    ? "🔀 Diff Reachability"
                    : "⚡ Trace Path"}
          </button>
        </form>

        {/* Row 3: Quick Service Presets (or BGP context) + Expandable Custom Header Controls */}
        <div class="reach-presets-row">
          {isControlPlane ? (
            <span
              class="pill pill-accent mono"
              data-testid="reach-bgp-context-badge"
              style="font-size:11px;"
              title="Control-Plane Session Check verifies bidirectional BGP TCP/179 reachability, TTL/GTSM, CoPP, and peer compatibility"
            >
              🤝 BGP Control-Plane · TCP/179 · TTL/GTSM &amp; CoPP
            </span>
          ) : (
            <>
              <span class="muted" style="font-size:11px;font-weight:600;">
                Service:
              </span>
              {SERVICE_PRESETS.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  data-testid={`reach-preset-${p.id}`}
                  aria-pressed={activePresetId === p.id}
                  class={activePresetId === p.id ? "proto-chip active-preset" : "proto-chip"}
                  onClick={() => applyServicePreset(p.id)}
                >
                  {p.label}
                </button>
              ))}
              {activePresetId === null ? (
                <span
                  class="pill pill-accent"
                  data-testid="reach-custom-preset-badge"
                  style="font-size:10.5px;"
                  title="Custom header overrides are active; click any Service preset to reset"
                >
                  Custom
                </span>
              ) : null}
            </>
          )}
          <button
            type="button"
            class="btn-ghost btn-sm"
            data-testid="reach-toggle-custom-headers"
            onClick={() => setShowCustomHeaders(!showCustomHeaders)}
          >
            {showCustomHeaders
              ? "▾ Hide Headers"
              : showConcreteOnlyFields
                ? "▸ Custom Headers / MPLS / MTU"
                : "▸ Custom Headers / MPLS"}
          </button>
        </div>

        {showCustomHeaders ? (
          <div class="nq-controls" data-testid="reach-custom-headers-panel" style="margin-top:8px;">
            <label class="reach-mini-field">
              <span>Proto</span>
              <select
                class="mono"
                data-testid="reach-proto-select"
                aria-label="Protocol"
                value={primaryProto}
                onChange={(e) => handleProtocolChange((e.currentTarget as HTMLSelectElement).value)}
              >
                {PROTOCOL_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </label>
            {supportsPorts ? (
              <>
                <label class="reach-mini-field">
                  <span>Dst Port</span>
                  <input
                    type="text"
                    class="mono"
                    data-testid="reach-dst-port-input"
                    aria-invalid={Boolean(dstPortError)}
                    value={dstPort}
                    placeholder={isSymbolic ? "443 or 8000-8080" : "443"}
                    onInput={(e) => {
                      setActivePresetId(null);
                      setDstPort((e.currentTarget as HTMLInputElement).value);
                    }}
                  />
                  {dstPortError ? (
                    <span
                      data-testid="reach-dst-port-error"
                      style="color:#f87171;font-size:10.5px;font-weight:500;"
                    >
                      {dstPortError}
                    </span>
                  ) : null}
                </label>
                <label class="reach-mini-field">
                  <span>Src Port</span>
                  <input
                    type="text"
                    class="mono"
                    data-testid="reach-src-port-input"
                    aria-invalid={Boolean(srcPortError)}
                    value={srcPort}
                    placeholder={isSymbolic ? "any or 1024-65535" : "ephemeral"}
                    onInput={(e) => {
                      setActivePresetId(null);
                      setSrcPort((e.currentTarget as HTMLInputElement).value);
                    }}
                  />
                  {srcPortError ? (
                    <span
                      data-testid="reach-src-port-error"
                      style="color:#f87171;font-size:10.5px;font-weight:500;"
                    >
                      {srcPortError}
                    </span>
                  ) : null}
                </label>
              </>
            ) : null}
            {isTcp ? <TcpFlagsPicker selected={tcpFlags} onToggle={handleToggleTcpFlag} /> : null}
            <label class="reach-mini-field">
              <span>TTL / Hop-Limit</span>
              <input
                type="number"
                class="mono"
                data-testid="reach-ttl-input"
                min="1"
                max="255"
                value={ttl}
                onInput={(e) => {
                  setActivePresetId(null);
                  setTtl((e.currentTarget as HTMLInputElement).value);
                }}
              />
            </label>
            <label class="reach-mini-field">
              <span>DSCP</span>
              <input
                type="number"
                class="mono"
                data-testid="reach-dscp-input"
                min="0"
                max="63"
                value={dscp}
                onInput={(e) => {
                  setActivePresetId(null);
                  setDscp((e.currentTarget as HTMLInputElement).value);
                }}
              />
            </label>
            <label class="reach-mini-field">
              <span>MPLS Ingress Labels</span>
              <input
                type="text"
                class="mono"
                data-testid="reach-mpls-labels-input"
                value={mplsStackRaw}
                placeholder="16004, 24055"
                onInput={(e) => {
                  setActivePresetId(null);
                  setMplsStackRaw((e.currentTarget as HTMLInputElement).value);
                }}
              />
            </label>
            {showConcreteOnlyFields ? (
              <>
                <label class="reach-mini-field">
                  <span>Packet Size (B)</span>
                  <input
                    type="number"
                    class="mono"
                    data-testid="reach-packet-size-input"
                    min="64"
                    max="9216"
                    value={packetSize}
                    onInput={(e) => {
                      setActivePresetId(null);
                      setPacketSize((e.currentTarget as HTMLInputElement).value);
                    }}
                  />
                </label>
                <label class="nq-check">
                  <input
                    type="checkbox"
                    data-testid="reach-df-bit-toggle"
                    checked={dfBit}
                    onChange={(e) => {
                      setActivePresetId(null);
                      setDfBit((e.currentTarget as HTMLInputElement).checked);
                    }}
                  />
                  <span>DF=1 (Don't Fragment)</span>
                </label>
              </>
            ) : null}
          </div>
        ) : null}

        {/* Row 4: Mode-Adapted Modifier Toggles, Scale-Safe Waypoints & Simulated Failures */}
        <div class="reach-modifiers-row">
          <label
            class="nq-check"
            title="Trace reverse return path and check stateful vs. asymmetric firewall drops"
          >
            <input
              type="checkbox"
              data-testid="reach-bidirectional-toggle"
              checked={bidirectional}
              onChange={(e) => setBidirectional((e.currentTarget as HTMLInputElement).checked)}
            />
            <span>Bidirectional Return</span>
          </label>

          {bidirectional && showConcreteOnlyFields ? (
            <label
              class="nq-check"
              title="Verify ICMPv6 Type 2 (Packet Too Big) return path for IPv6 PMTUD"
            >
              <input
                type="checkbox"
                data-testid="reach-ipv6-pmtud-toggle"
                checked={checkIpv6Pmtud}
                onChange={(e) => setCheckIpv6Pmtud((e.currentTarget as HTMLInputElement).checked)}
              />
              <span>Verify IPv6 PMTUD</span>
            </label>
          ) : null}

          <label
            class="nq-check"
            title="Ignore transit ACLs/firewalls to separate routing blackholes from security drops"
          >
            <input
              type="checkbox"
              data-testid="reach-bypass-acls-toggle"
              checked={ignoreFilters}
              onChange={(e) => setIgnoreFilters((e.currentTarget as HTMLInputElement).checked)}
            />
            <span>Bypass ACLs/Firewalls</span>
          </label>

          {/* Scale-Safe + Must Traverse Waypoint Picker */}
          <DeviceTypeaheadPicker
            items={pickerDevices}
            selected={mustTraverse}
            placeholder="+ Must Traverse..."
            ariaLabel="Must Traverse device"
            testIdPrefix="reach-must-traverse"
            title="Require traffic to transit one or more specific devices"
            width="156px"
            onAdd={(val) => {
              if (!mustTraverse.includes(val)) {
                setMustTraverse([...mustTraverse, val]);
              }
            }}
          />

          {/* Scale-Safe + Must Avoid Waypoint Picker */}
          <DeviceTypeaheadPicker
            items={pickerDevices}
            selected={mustAvoid}
            placeholder="+ Must Avoid..."
            ariaLabel="Must Avoid device"
            testIdPrefix="reach-must-avoid"
            title="Forbid traffic from transiting specific devices"
            width="146px"
            onAdd={(val) => {
              if (!mustAvoid.includes(val)) {
                setMustAvoid([...mustAvoid, val]);
              }
            }}
          />

          {/* Scale-Safe + Simulate Link/Node Down Picker */}
          <DeviceTypeaheadPicker
            items={pickerDevices}
            selected={severedNodes}
            placeholder="+ Simulate Down (Alt+Click)..."
            ariaLabel="Simulate Down device or link"
            testIdPrefix="reach-simulate-down"
            title="Type a device or link (a↔b) and press Enter, pick from matches, or Alt+Click on the Topology Canvas"
            width="198px"
            highlighted={isWhatIf}
            onAdd={handleAddSimulateDown}
          />

          {isWhatIf ? (
            <label
              style="display:inline-flex;align-items:center;gap:6px;font-size:11px;font-weight:600;color:var(--text-2);"
              title={STAGE_SNAPSHOT_TOOLTIP}
            >
              <span>Compare Against Staged Snapshot (optional)</span>
              <input
                type="text"
                class="mono"
                data-testid="reach-stage-id-input"
                title={STAGE_SNAPSHOT_TOOLTIP}
                value={stageId}
                placeholder="staged snapshot ID..."
                style="width:165px;padding:4px 8px;font-size:11.5px;"
                onInput={(e) => setStageId((e.currentTarget as HTMLInputElement).value)}
              />
            </label>
          ) : null}
        </div>

        {/* Active Waypoint & Severed Link/Node Chips */}
        {mustTraverse.length > 0 ||
        mustAvoid.length > 0 ||
        severedNodes.length > 0 ||
        severedEdges.length > 0 ? (
          <div class="sv-chips" data-testid="reach-active-constraint-chips" style="margin-top:6px;">
            {mustTraverse.map((w) => (
              <span key={`req-${w}`} class="pill pill-ok mono">
                Must Traverse: {w}
                <button
                  type="button"
                  class="saved-cohort-del"
                  onClick={() => setMustTraverse(mustTraverse.filter((x) => x !== w))}
                >
                  ×
                </button>
              </span>
            ))}
            {mustAvoid.map((w) => (
              <span key={`forb-${w}`} class="pill pill-warn mono">
                Must Avoid: {w}
                <button
                  type="button"
                  class="saved-cohort-del"
                  onClick={() => setMustAvoid(mustAvoid.filter((x) => x !== w))}
                >
                  ×
                </button>
              </span>
            ))}
            {severedNodes.map((n) => (
              <span key={`fn-${n}`} class="pill pill-err mono">
                ⚡ Node Down: {n}
                <button type="button" class="saved-cohort-del" onClick={() => removeSeveredNode(n)}>
                  ×
                </button>
              </span>
            ))}
            {severedEdges.map((edgeId) => (
              <span key={`fe-${edgeId}`} class="pill pill-err mono">
                ✂ Link Down: {edgeId}
                <button
                  type="button"
                  class="saved-cohort-del"
                  onClick={() => removeSeveredEdge(edgeId)}
                >
                  ×
                </button>
              </span>
            ))}
          </div>
        ) : null}

        {errorMsg ? (
          <div class="status-banner is-err" style="margin-top:8px;">
            {errorMsg}
          </div>
        ) : null}

        {/* Results Area: Symbolic Matrix / Header Cubes / What-If Diff + Hop-by-Hop Packet Diff Timeline */}
        {response ? (
          <div style="margin-top:10px;">
            <SymbolicExplorer
              response={response}
              request={lastRequest ?? buildRequest()}
              onTraceWitness={handleTraceWitness}
            />
            <HopTimelineInspector
              response={response}
              snapshotId={snapshotId}
              lens={lens}
              {...(onFocusNode ? { onFocusNode } : {})}
              {...(onUnfoldTransit ? { onUnfoldTransit } : {})}
              {...(onOpenProvenance ? { onOpenProvenance } : {})}
            />
          </div>
        ) : null}
      </div>
    </div>
  );
}
