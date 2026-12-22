import { useState } from "preact/hooks";
import type {
  AssertionFailureDiagnosisWire,
  CohortMatrixCell,
  ConfigCitationWire,
  HeaderCubeRow,
  ReachabilityAnalyzeRequest,
  ReachabilityAnalyzeResponse,
  WitnessPacketWire,
} from "./types";

function formatCitationBadge(cit: ConfigCitationWire): string {
  const base =
    cit.source_file
      ?.split(/[/\\]/)
      .filter((s) => s.length > 0)
      .pop() ?? cit.device;
  return cit.line_start === cit.line_end
    ? `${base}:L${cit.line_start}`
    : `${base}:L${cit.line_start}-L${cit.line_end}`;
}

function verdictBadgeClass(v: string | undefined): string {
  const s = (v ?? "").toLowerCase();
  if (s.includes("permit") || s.includes("accept") || s === "reachable" || s === "established") {
    return "pill pill-ok mono";
  }
  if (s.includes("partial") || s.includes("cond")) {
    return "pill pill-warn mono";
  }
  return "pill pill-err mono";
}

export interface GeneratedAuditSuiteSnippet {
  name: string;
  assertions: Array<Record<string, unknown>>;
}

/**
 * Generates a ready-to-save declarative `NetworkAuditSuite` JSON document from the active
 * Reachability Studio query (`must_reach`, `must_isolate`, `session_must_establish`, waypoints, bidirectional).
 */
export function buildAssertionSnippet(
  req: ReachabilityAnalyzeRequest,
  serverAssertion?: Record<string, unknown>,
): GeneratedAuditSuiteSnippet {
  const intent =
    req.intent && req.intent !== "explore"
      ? req.intent
      : req.mode === "control_plane_session"
        ? "session_must_establish"
        : "must_reach";
  const slug = `${intent}:${req.src || "any"}->${req.dst || "any"}`
    .replace(/[^a-zA-Z0-9_:.-]+/g, "_")
    .slice(0, 96);

  if (serverAssertion && Object.keys(serverAssertion).length > 0) {
    if (Array.isArray((serverAssertion as { assertions?: unknown }).assertions)) {
      return serverAssertion as unknown as GeneratedAuditSuiteSnippet;
    }
    return {
      name: `reachability-gate-${intent}`,
      assertions: [{ name: slug, ...serverAssertion }],
    };
  }

  const assertionObj: Record<string, unknown> = {
    name: slug,
    category: req.mode === "control_plane_session" ? "bgp" : "security",
    severity: intent === "must_isolate" ? "critical" : "high",
    kind:
      intent === "must_isolate"
        ? "no_flows_succeeded"
        : intent === "session_must_establish"
          ? "bgp_session_established"
          : req.bidirectional
            ? "bidirectional_reachability"
            : "all_flows_succeeded",
    src: req.src,
    dst: req.dst,
    ...(req.ip_version ? { ip_version: req.ip_version } : {}),
    ...(req.protocols && req.protocols.length > 0 ? { protocols: req.protocols } : {}),
    ...(req.dst_ports && req.dst_ports.length > 0 ? { dst_ports: req.dst_ports } : {}),
    ...(req.bidirectional ? { bidirectional: true } : {}),
    ...(req.check_ipv6_pmtud ? { check_ipv6_pmtud: true } : {}),
    ...(req.path_constraints &&
    (req.path_constraints.required_transit.length > 0 ||
      req.path_constraints.forbidden_transit.length > 0)
      ? { path_constraints: req.path_constraints }
      : {}),
  };

  return {
    name: `reachability-gate-${intent}`,
    assertions: [assertionObj],
  };
}

/**
 * Symbolic Cohort Reachability Matrix (`Source Group × Destination Group`),
 * Permitted / Blocked BDD Header-Cube Envelope Explorer, What-If Diff View,
 * and 1-Click `📌 Save as Assertion` panel.
 */
export function SymbolicExplorer({
  response,
  request,
  onTraceWitness,
}: {
  response: ReachabilityAnalyzeResponse;
  request: ReachabilityAnalyzeRequest;
  onTraceWitness?: (witness: WitnessPacketWire, index: number) => void;
}) {
  const [selectedCell, setSelectedCell] = useState<string | null>(null);
  const [showAssertionJson, setShowAssertionJson] = useState(false);
  const [copied, setCopied] = useState(false);

  const matrix: CohortMatrixCell[] = response.matrix ?? [];
  const cubes: HeaderCubeRow[] = response.header_cubes ?? [];
  const diff = response.what_if_diff;

  const srcGroups = [...new Set(matrix.map((c) => c.src_group))];
  const dstGroups = [...new Set(matrix.map((c) => c.dst_group))];
  const cellLookup = new Map<string, CohortMatrixCell>();
  for (const cell of matrix) {
    cellLookup.set(`${cell.src_group}:::${cell.dst_group}`, cell);
  }

  const assertionSnippet = JSON.stringify(
    buildAssertionSnippet(request, response.assertion_json),
    null,
    2,
  );

  const handleCopyAssertion = async () => {
    try {
      if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(assertionSnippet);
      }
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  const handleDownloadAssertion = () => {
    if (typeof document === "undefined" || typeof Blob === "undefined") return;
    const blob = new Blob([assertionSnippet], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "reachability_assertion.json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div class="reach-symbolic-wrap" data-testid="symbolic-explorer">
      {/* Action Header + 1-Click Save as Assertion */}
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin:10px 0;">
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          <span class={response.accepted ? "pill pill-ok" : "pill pill-err"}>
            {response.intent_satisfied === false
              ? "INTENT VIOLATED ✕"
              : response.accepted
                ? "REACHABLE / PERMITTED"
                : "ISOLATED / BLOCKED"}
          </span>
          <span class="pill mono">Epistemic: {response.epistemic_verdict}</span>
          {response.hydrated_cone_devices !== undefined ? (
            <span class="pill pill-accent mono">
              Transit Cone: {response.hydrated_cone_devices} devs
            </span>
          ) : null}
        </div>
        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
          <button
            type="button"
            class="btn-ghost btn-sm"
            data-testid="save-as-assertion-btn"
            onClick={() => setShowAssertionJson(!showAssertionJson)}
          >
            📌 Save as Assertion
          </button>
          {showAssertionJson ? (
            <>
              <button
                type="button"
                class="btn-ghost btn-sm"
                data-testid="copy-assertion-json-btn"
                onClick={() => void handleCopyAssertion()}
              >
                {copied ? "✓ Copied!" : "Copy JSON"}
              </button>
              <button type="button" class="btn-ghost btn-sm" onClick={handleDownloadAssertion}>
                ⬇ Download .json
              </button>
            </>
          ) : null}
        </div>
      </div>

      {showAssertionJson ? (
        <div class="card" data-testid="save-assertion-panel" style="margin-bottom:10px;">
          <div class="card-header">
            <h3>📌 Continuous Compliance Gate (`NetworkAuditSuite` JSON)</h3>
            <span class="pill pill-purple mono">~/.config/hier_config/assertions/</span>
          </div>
          <pre class="mono">{assertionSnippet}</pre>
        </div>
      ) : null}

      {/* Cohort Reachability Matrix (Source Group x Destination Group) */}
      {matrix.length > 0 ? (
        <div class="card" data-testid="cohort-reachability-matrix" style="margin-bottom:10px;">
          <div class="card-header">
            <h3>Source Group × Destination Group Cohort Matrix</h3>
            <span class="pill mono">
              {srcGroups.length} × {dstGroups.length} cohorts
            </span>
          </div>
          <div class="table-wrap">
            <table data-sortable="false">
              <thead>
                <tr>
                  <th>Source \ Destination</th>
                  {dstGroups.map((dg) => (
                    <th key={dg} class="mono">
                      {dg}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {srcGroups.map((sg) => (
                  <tr key={sg}>
                    <td class="mono">
                      <strong>{sg}</strong>
                    </td>
                    {dstGroups.map((dg) => {
                      const key = `${sg}:::${dg}`;
                      const cell = cellLookup.get(key);
                      if (!cell) {
                        return (
                          <td key={dg} class="muted mono">
                            —
                          </td>
                        );
                      }
                      const drift =
                        cell.ipv4_verdict &&
                        cell.ipv6_verdict &&
                        cell.ipv4_verdict.toLowerCase() !== cell.ipv6_verdict.toLowerCase();
                      return (
                        <td
                          key={dg}
                          onClick={() => setSelectedCell(selectedCell === key ? null : key)}
                          onKeyDown={(ev) => {
                            if (ev.key === "Enter" || ev.key === " ") {
                              ev.preventDefault();
                              setSelectedCell(selectedCell === key ? null : key);
                            }
                          }}
                          style="cursor:pointer;"
                        >
                          <div style="display:flex;flex-direction:column;gap:4px;">
                            <div style="display:flex;align-items:center;gap:5px;flex-wrap:wrap;">
                              <span class={verdictBadgeClass(cell.verdict)}>{cell.verdict}</span>
                              {drift ? <span class="pill pill-warn">⚠ v4/v6 Drift</span> : null}
                              {cell.witness && onTraceWitness ? (
                                <button
                                  type="button"
                                  class="btn-ghost btn-sm"
                                  onClick={(ev) => {
                                    ev.stopPropagation();
                                    if (cell.witness) onTraceWitness(cell.witness, 0);
                                  }}
                                >
                                  ▶ Witness
                                </button>
                              ) : null}
                            </div>
                            {cell.ipv4_verdict || cell.ipv6_verdict ? (
                              <span class="muted mono" style="font-size:10.5px;">
                                {cell.ipv4_verdict ? `v4:${cell.ipv4_verdict}` : ""}{" "}
                                {cell.ipv6_verdict ? `v6:${cell.ipv6_verdict}` : ""}
                              </span>
                            ) : null}
                            {cell.summary ? (
                              <span class="muted" style="font-size:11px;">
                                {cell.summary}
                              </span>
                            ) : null}
                          </div>
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}

      {/* Permitted / Blocked BDD Header-Cube Envelope Table */}
      {cubes.length > 0 ? (
        <div class="card" data-testid="header-cube-table" style="margin-bottom:10px;">
          <div class="card-header">
            <h3>Permitted & Blocked Header-Space Cubes (336-bit BDD Summary)</h3>
            <span class="pill pill-accent mono">{cubes.length} equivalence cube(s)</span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Verdict</th>
                  <th>Family</th>
                  <th>Protocol</th>
                  <th>Source Envelope</th>
                  <th>Destination Envelope</th>
                  <th>Ports / Type</th>
                  <th>Attribution</th>
                  <th>Witness</th>
                </tr>
              </thead>
              <tbody>
                {cubes.map((cube, idx) => (
                  <tr key={idx}>
                    <td>
                      <span class={verdictBadgeClass(cube.action || cube.disposition)}>
                        {cube.action || cube.disposition || "CUBE"}
                      </span>
                    </td>
                    <td class="mono">{cube.ip_version ?? "dual"}</td>
                    <td class="mono">{cube.protocol.toUpperCase()}</td>
                    <td class="mono">{cube.src_ips ?? "any"}</td>
                    <td class="mono">{cube.dst_ips ?? "any"}</td>
                    <td class="mono">{cube.ports ?? "all"}</td>
                    <td class="mono muted">{cube.blocked_by ?? "Routed FIB"}</td>
                    <td>
                      {cube.witness && onTraceWitness ? (
                        <button
                          type="button"
                          class="btn-ghost btn-sm"
                          data-testid={`trace-witness-btn-${idx}`}
                          onClick={() => {
                            if (cube.witness) onTraceWitness(cube.witness, idx);
                          }}
                        >
                          ▶ Trace Witness
                        </button>
                      ) : (
                        <span class="muted">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}

      {/* Failure / What-If Differential Blast Radius */}
      {diff ? (
        <div class="card" data-testid="whatif-reachability-diff">
          <div class="card-header">
            <h3>🔀 Failure / What-If Blast Radius Differential</h3>
            <span class="pill pill-purple mono">{diff.changed_flow_count} changed flow(s)</span>
          </div>
          <div class="diff-summary">
            <div class="diff-box">
              <div class="kpi-label">Changed Flows</div>
              <div class="kpi-value">{diff.changed_flow_count}</div>
            </div>
            <div class="diff-box is-reg">
              <div class="kpi-label">Lost Reachability</div>
              <div class="kpi-value" style="color:var(--err);">
                {diff.lost_flows.length}
              </div>
            </div>
            <div class="diff-box is-exp">
              <div class="kpi-label">Newly Reachable</div>
              <div class="kpi-value" style="color:var(--ok);">
                {diff.gained_flows.length}
              </div>
            </div>
          </div>
          {diff.lost_flows.length > 0 || diff.gained_flows.length > 0 ? (
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Impact</th>
                    <th>Flow</th>
                    <th>Before → After</th>
                    <th>Witness</th>
                  </tr>
                </thead>
                <tbody>
                  {[
                    ...diff.lost_flows.map((f) => ({ kind: "LOST", item: f })),
                    ...diff.gained_flows.map((f) => ({ kind: "GAINED", item: f })),
                  ].map(({ kind, item }, idx) => (
                    <tr key={idx}>
                      <td>
                        <span class={kind === "LOST" ? "pill pill-err mono" : "pill pill-ok mono"}>
                          {kind}
                        </span>
                      </td>
                      <td class="mono">
                        {item.src ?? "?"} → {item.dst ?? "?"}{" "}
                        {item.protocol ? `(${item.protocol}/${item.dst_port ?? "*"})` : ""}
                      </td>
                      <td class="mono muted">
                        {item.before_disposition ?? "—"} → {item.after_disposition ?? "—"}
                        {item.summary ? ` · ${item.summary}` : ""}
                      </td>
                      <td>
                        {item.witness && onTraceWitness ? (
                          <button
                            type="button"
                            class="btn-ghost btn-sm"
                            onClick={() => {
                              if (item.witness) onTraceWitness(item.witness, idx);
                            }}
                          >
                            ▶ Trace
                          </button>
                        ) : (
                          <span class="muted">—</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

/**
 * Root-Cause-Attributed Assertion Failure Card (`AssertionFailureDiagnosis`).
 * Renders `failure_kind` pill, clickable `(device, interface, vrf, rule_name, seq/line)` provenance,
 * 3-way zero-row stage disambiguation, and 1-click `▶ Replay on Topology Canvas`.
 */
export function AssertionDiagnosisCard({
  diagnosis,
  onReplayWitness,
  onOpenProvenance,
}: {
  diagnosis: AssertionFailureDiagnosisWire;
  onReplayWitness?: (witness: WitnessPacketWire) => void;
  onOpenProvenance?: (device: string, ruleName?: string, line?: number) => void;
}) {
  const b = diagnosis.blame;
  const z = diagnosis.zero_row_stage;
  const w = diagnosis.witness;

  return (
    <div class="assertion-diagnosis-box" data-testid="assertion-diagnosis-card">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
          <span
            class="pill pill-err mono"
            data-testid="assertion-failure-kind"
            style="font-weight:700;"
          >
            {diagnosis.failure_kind}
          </span>
          {b ? (
            <button
              type="button"
              class="drill-chip mono"
              data-drill-kind={b.rule_name ? "acl" : "device"}
              data-drill-name={b.rule_name ?? b.device}
              data-drill-device={b.device}
              data-provenance-device={b.device}
              data-provenance-line={b.line !== undefined ? String(b.line) : undefined}
              onClick={() => onOpenProvenance?.(b.device, b.rule_name, b.line)}
            >
              📍 {b.device}
              {b.interface ? ` [${b.interface}]` : ""}
              {b.vrf ? ` · VRF ${b.vrf}` : ""}
              {b.rule_name ? ` · ${b.rule_name}` : ""}
              {b.rule_seq ? ` seq ${b.rule_seq}` : ""}
              {b.line !== undefined ? ` :L${b.line}` : ""}
            </button>
          ) : null}
        </div>
        {w && onReplayWitness ? (
          <button
            type="button"
            class="btn btn-sm"
            data-testid="replay-witness-canvas-btn"
            onClick={() => onReplayWitness(w)}
          >
            ▶ Replay on Topology Canvas
          </button>
        ) : null}
      </div>

      {z ? (
        <div
          class="status-banner is-warn"
          data-testid="zero-row-disambiguation"
          style="margin:6px 0;"
        >
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
            <span class="pill pill-warn mono">{z.stage}</span>
            <span>{z.explanation}</span>
          </div>
        </div>
      ) : null}

      {w ? (
        <div class="mono muted" style="font-size:11.5px;margin-top:4px;">
          Witness: {w.src_node ? `${w.src_node} ` : ""}
          {w.src_ip ?? "?"} → {w.dst_ip ?? "?"}
          {w.protocol ? ` (${w.protocol.toUpperCase()}${w.dst_port ? `/${w.dst_port}` : ""})` : ""}
          {w.vrf ? ` · VRF ${w.vrf}` : ""}
        </div>
      ) : null}

      {diagnosis.citations && diagnosis.citations.length > 0 ? (
        <div
          class="citation-badges"
          data-testid="diagnosis-citations"
          style="display:flex;flex-direction:column;gap:4px;margin-top:6px;"
        >
          {diagnosis.citations.map((cit, idx) => (
            <details key={`${cit.device}-${cit.line_start}-${idx}`} class="citation-item">
              <summary
                class="drill-chip mono"
                data-testid="citation-badge"
                data-provenance-device={cit.device}
                data-provenance-line={String(cit.line_start)}
                style="cursor:pointer;display:inline-block;"
              >
                {formatCitationBadge(cit)}
              </summary>
              <pre
                class="mono"
                data-testid="citation-stanza"
                style="margin:4px 0 0;padding:6px 8px;font-size:11.5px;overflow-x:auto;border-radius:4px;background:var(--bg-subtle, rgba(0,0,0,0.06));"
              >
                {cit.stanza}
              </pre>
            </details>
          ))}
        </div>
      ) : null}
    </div>
  );
}
