import { useState } from "preact/hooks";
import { buildIsolatePathUrl } from "./path_viz";
import type {
  ConfigCitationWire,
  ReachabilityAnalyzeResponse,
  RichTraceBranchWire,
  RichTraceHopWire,
  SessionCheckResult,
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

function securityPillClass(verdict: string | undefined, disposition: string | undefined): string {
  const v = (verdict ?? "").toUpperCase();
  if (v === "PERMIT" || v === "STATEFUL_SESSION_PERMITTED") return "pill pill-ok mono";
  if (v.includes("MPLS_BYPASSED") || v.includes("MPLS-BYPASSED") || v.includes("SKIPPED")) {
    return "pill pill-warn mono";
  }
  if (v.includes("COPP") || v === "DENY" || v === "DENIED") return "pill pill-err mono";
  const d = (disposition ?? "").toLowerCase();
  if (d.includes("deny") || d.includes("drop")) return "pill pill-err mono";
  return "pill pill-ok mono";
}

function formatSecurityVerdict(hop: RichTraceHopWire): { label: string; note?: string } {
  const sec = (hop.security_verdict ?? "").toUpperCase();
  if (sec.includes("MPLS_BYPASSED") || sec.includes("MPLS-BYPASSED")) {
    return {
      label: "MPLS-BYPASSED",
      note: "MPLS Label-Switched (inner IPv4/IPv6 header not inspected by L3 ACL)",
    };
  }
  if (sec.includes("COPP")) {
    return {
      label: "COPP-DROP",
      note: "Local-delivery packet dropped by Control-Plane / lo0 receive policy",
    };
  }
  if (sec.includes("SKIPPED")) {
    return {
      label: "FILTER-SKIPPED",
      note: "Bypass ACLs/Firewalls active — showing underlying routed path",
    };
  }
  if (sec === "DENY" || sec === "DENIED" || (hop.disposition ?? "").toLowerCase().includes("den")) {
    return {
      label: "DENY",
      ...(hop.l7_conditional_predicate
        ? { note: `L7 predicate: ${hop.l7_conditional_predicate}` }
        : {}),
    };
  }
  if (hop.l7_conditional_predicate) {
    return {
      label: "CONDITIONAL PERMIT",
      note: `Unverified L7 predicate: ${hop.l7_conditional_predicate}`,
    };
  }
  return { label: sec || "PERMIT" };
}

function formatEncapAndHeaderDiff(hop: RichTraceHopWire): string[] {
  const pills: string[] = [];
  if (hop.mpls_action) {
    pills.push(hop.mpls_action.replace("->", "→"));
  }
  if (hop.mpls_labels && hop.mpls_labels.length > 0) {
    pills.push(`MPLS [${hop.mpls_labels.join("/")}]`);
  }
  if (hop.srv6_sids && hop.srv6_sids.length > 0) {
    pills.push(`${hop.srv6_action ? `${hop.srv6_action} ` : ""}uSID ${hop.srv6_sids.join(", ")}`);
  }
  if (hop.vni !== undefined) {
    pills.push(`VXLAN VNI ${hop.vni}`);
  }
  if (hop.encap) {
    pills.push(hop.encap);
  }
  if (hop.nat_pre || hop.nat_post) {
    const pre = hop.nat_pre ?? "?";
    const post = hop.nat_post ?? "?";
    const isNat64 = pre.includes(":") !== post.includes(":");
    pills.push(`${isNat64 ? "NAT64 " : ""}${pre} → ${post}`);
  }
  return pills;
}

function formatMtuSummary(hop: RichTraceHopWire): { ok: boolean; text: string } {
  const mplsOverhead = (hop.mpls_labels?.length ?? 0) * 4;
  if (hop.wire_packet_bytes !== undefined && hop.effective_mtu !== undefined) {
    const ok = hop.mtu_ok !== false && hop.wire_packet_bytes <= hop.effective_mtu;
    const cmp = ok ? "≤" : ">";
    const mark = ok ? "✓" : "✕ MTU Drop";
    const mplsNote =
      mplsOverhead > 0 ? ` (+${mplsOverhead}B MPLS · ${hop.mpls_labels?.length ?? 0} labels)` : "";
    return {
      ok,
      text: `${hop.wire_packet_bytes}B ${cmp} ${hop.effective_mtu}B MTU ${mark}${mplsNote}`,
    };
  }
  if (hop.mtu_ok === false) {
    return { ok: false, text: "MTU Exceeded ✕" };
  }
  if (mplsOverhead > 0) {
    return { ok: true, text: `+${mplsOverhead}B MPLS (${hop.mpls_labels?.length ?? 0} labels) ✓` };
  }
  return { ok: true, text: "MTU Clear ✓" };
}

/**
 * 6-Field Structured Hop Decision Card:
 * 1. Ingress (`node · iface · VRF · Zone · TTL`)
 * 2. Forwarding / LFIB Lookup + ECMP Split
 * 3. Live MPLS / SRv6 / NAT / NAT64 Header Diff Pills
 * 4. Security & CoPP Verdict (`PERMIT` / `DENY` / `MPLS-BYPASSED` / `COPP-DROP` + clickable CLI provenance)
 * 5. Trust & Overhead-Aware MTU (`Proven` / `Conditional` + wire frame vs. link/MPLS MTU)
 * 6. Disposition & Node Focus Hook
 */
export function HopDecisionCard({
  hop,
  hopNumber,
  foldedCohortLabel,
  onFocusNode,
  onOpenProvenance,
}: {
  hop: RichTraceHopWire;
  hopNumber: number;
  foldedCohortLabel?: string;
  onFocusNode?: (nodeId: string) => void;
  onOpenProvenance?: (device: string, aclName?: string, aclLine?: string) => void;
}) {
  const sec = formatSecurityVerdict(hop);
  const secCls = securityPillClass(hop.security_verdict, hop.disposition);
  const encapPills = formatEncapAndHeaderDiff(hop);
  const mtu = formatMtuSummary(hop);
  const epi = (hop.epistemic_verdict ?? "proven").toLowerCase();
  const epiCls =
    epi === "unverifiable"
      ? "pill pill-err"
      : epi === "conditional"
        ? "pill pill-warn"
        : "pill pill-ok";

  const forwardingText = hop.matched_prefix
    ? `${hop.matched_prefix} (${hop.route_protocol ?? "fib"})`
    : hop.mpls_action
      ? `LFIB ${hop.mpls_action.replace("->", "→")}`
      : hop.srv6_action
        ? `SRv6 ${hop.srv6_action}`
        : hop.pbr_action
          ? `PBR ${hop.pbr_action}`
          : "Connected / Local";

  return (
    <div class="card hop-decision-card reach-hop-card" data-testid="hop-decision-card">
      <div class="card-header" style="margin-bottom:8px;">
        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
          <strong class="mono">
            Hop {hopNumber}: {hop.node}
          </strong>
          {foldedCohortLabel ? <span class="pill pill-accent">{foldedCohortLabel}</span> : null}
          {hop.ecmp_total && hop.ecmp_total > 1 ? (
            <span class="pill pill-purple mono">
              ECMP {hop.ecmp_index ?? 1}/{hop.ecmp_total}
            </span>
          ) : null}
        </div>
        <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
          {hop.disposition ? <span class="pill mono">{hop.disposition}</span> : null}
          {onFocusNode ? (
            <button type="button" class="btn-ghost btn-sm" onClick={() => onFocusNode(hop.node)}>
              Focus
            </button>
          ) : null}
        </div>
      </div>

      <div class="kv-grid">
        {/* 1. Ingress */}
        <span class="kv-key">1. Ingress</span>
        <span class="kv-val mono">
          {hop.ingress_interface ?? "local"} · VRF {hop.vrf ?? "default"}
          {hop.zone_in ? ` · Zone ${hop.zone_in}` : ""}
          {hop.ttl !== undefined ? ` · TTL ${hop.ttl}` : ""}
          {hop.egress_interface ? ` → ${hop.egress_interface}` : ""}
        </span>

        {/* 2. Forwarding / LFIB Lookup */}
        <span class="kv-key">2. Forwarding / LFIB</span>
        <span class="kv-val mono">{forwardingText}</span>

        {/* 3. Encap & Header Diff */}
        <span class="kv-key">3. Encap / Header Diff</span>
        <span class="kv-val">
          {encapPills.length > 0 ? (
            <span class="sv-chips">
              {encapPills.map((p, idx) => (
                <span key={idx} class="pill pill-purple mono">
                  {p}
                </span>
              ))}
            </span>
          ) : (
            <span class="muted mono">Unmodified L3 IP</span>
          )}
        </span>

        {/* 4. Security & CoPP Verdict */}
        <span class="kv-key">4. Security & CoPP</span>
        <span class="kv-val">
          <span style="display:flex;flex-wrap:wrap;align-items:center;gap:6px;">
            <span class={secCls}>{sec.label}</span>
            {hop.acl_name ? (
              <button
                type="button"
                class="drill-chip mono"
                data-drill-kind="acl"
                data-drill-name={hop.acl_name}
                data-drill-device={hop.node}
                data-provenance-device={hop.node}
                onClick={() => onOpenProvenance?.(hop.node, hop.acl_name, hop.acl_line)}
              >
                {hop.acl_name}
                {hop.acl_line ? ` · ${hop.acl_line}` : ""}
              </button>
            ) : null}
            {sec.note ? (
              <span class="muted" style="font-size:11.5px;">
                {sec.note}
              </span>
            ) : null}
          </span>
        </span>

        {/* 5. Trust & Overhead-Aware MTU */}
        <span class="kv-key">5. Trust & MTU</span>
        <span class="kv-val">
          <span style="display:flex;flex-wrap:wrap;align-items:center;gap:6px;">
            <span class={epiCls}>{epi}</span>
            <span class={mtu.ok ? "pill pill-ok mono" : "pill pill-err mono"}>{mtu.text}</span>
          </span>
        </span>

        {/* 6. Source-Config Provenance Citations */}
        {hop.citations && hop.citations.length > 0 ? (
          <>
            <span class="kv-key">6. Citations</span>
            <span class="kv-val" data-testid="hop-citations">
              <div style="display:flex;flex-direction:column;gap:4px;">
                {hop.citations.map((cit, idx) => (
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
            </span>
          </>
        ) : null}
      </div>
    </div>
  );
}

/** 6th Field: Control-Plane BGP Session Bring-Up Checklist Card. */
export function BgpSessionChecklistCard({ session }: { session: SessionCheckResult }) {
  return (
    <div class="card reach-session-card" data-testid="bgp-session-checklist-card">
      <div class="card-header">
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          <h3>🤝 BGP Session Bring-Up Checklist (Config + Bidirectional TCP/179)</h3>
          <span class={session.established ? "pill pill-ok mono" : "pill pill-err mono"}>
            {session.established ? "ESTABLISHED ✓" : "OBSTRUCTED ✕"}
          </span>
        </div>
      </div>
      <div class="sv-list">
        {session.checks.map((chk, idx) => (
          <div
            key={idx}
            class="sv-item"
            style="flex-direction:row;align-items:center;justify-content:space-between;gap:10px;"
          >
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
              <span class={chk.passed ? "pill pill-ok mono" : "pill pill-err mono"}>
                {chk.passed ? "PASS" : "FAIL"}
              </span>
              <strong>{chk.name}</strong>
            </div>
            <span class="mono muted" style="font-size:12px;">
              {chk.detail}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

/** Coordinated Forward + Return Hop-by-Hop Timeline & Dual-Stack Drift Banner. */
export function HopTimelineInspector({
  response,
  snapshotId,
  lens,
  onFocusNode,
  onUnfoldTransit,
  onOpenProvenance,
}: {
  response: ReachabilityAnalyzeResponse;
  snapshotId: string;
  lens: string;
  onFocusNode?: (nodeId: string) => void;
  onUnfoldTransit?: (devices: string[]) => void;
  onOpenProvenance?: (device: string, aclName?: string, aclLine?: string) => void;
}) {
  const [passTab, setPassTab] = useState<"forward" | "return">("forward");
  const [branchIdx, setBranchIdx] = useState(0);

  const forwardBranches: RichTraceBranchWire[] =
    response.forward_traces && response.forward_traces.length > 0
      ? response.forward_traces
      : (response.session_check?.forward_traces ?? []);
  const returnBranches: RichTraceBranchWire[] =
    response.return_traces && response.return_traces.length > 0
      ? response.return_traces
      : (response.session_check?.return_traces ?? []);

  const activeBranches = passTab === "return" ? returnBranches : forwardBranches;
  const clampedBranchIdx = Math.min(branchIdx, Math.max(0, activeBranches.length - 1));
  const activeHops = activeBranches[clampedBranchIdx]?.hops ?? [];

  const allTransit = new Set<string>(response.traversed_nodes ?? []);
  for (const b of [...forwardBranches, ...returnBranches]) {
    for (const h of b.hops ?? []) {
      if (h.node) allTransit.add(h.node);
    }
  }
  const transitList = [...allTransit];
  const isolateHref =
    snapshotId && transitList.length > 0
      ? buildIsolatePathUrl(snapshotId, lens || "l3_routing", transitList)
      : "";

  return (
    <div class="reach-timeline-wrap" data-testid="reach-timeline-inspector">
      {/* Dual-Stack Policy Drift Callout */}
      {response.dual_stack ? (
        <div
          class={response.dual_stack.policy_drift ? "status-banner is-warn" : "status-banner is-ok"}
          data-testid="dual-stack-banner"
        >
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
              <strong>Dual-Stack Evaluation:</strong>
              {response.dual_stack.ipv4_verdict ? (
                <span class="pill mono">IPv4: {response.dual_stack.ipv4_verdict}</span>
              ) : null}
              {response.dual_stack.ipv6_verdict ? (
                <span class="pill mono">IPv6: {response.dual_stack.ipv6_verdict}</span>
              ) : null}
              {response.dual_stack.policy_drift ? (
                <span class="pill pill-err">⚠ Policy Drift Detected!</span>
              ) : null}
            </div>
            {response.dual_stack.summary ? (
              <span class="mono" style="font-size:12px;">
                {response.dual_stack.summary}
              </span>
            ) : null}
          </div>
        </div>
      ) : null}

      {/* Asymmetric Return / IPv6 PMTUD Warnings */}
      {response.asymmetric_return || response.ipv6_pmtud_ok === false ? (
        <div class="status-banner is-err" data-testid="asymmetric-or-pmtud-banner">
          {response.asymmetric_return ? (
            <div>
              <strong>⚠ Asymmetric Return Path:</strong> Reverse flow traverses hops outside the
              forward path (dashed rose on canvas) — verify stateful firewall HA sync!
            </div>
          ) : null}
          {response.ipv6_pmtud_ok === false ? (
            <div>
              <strong>⚠ IPv6 PMTUD Blackhole Risk:</strong>{" "}
              {response.ipv6_pmtud_detail ??
                "ICMPv6 Type 2 (Packet Too Big) return path is blocked!"}
            </div>
          ) : null}
        </div>
      ) : null}

      {/* BGP Session Checklist when in Control-Plane Session Mode */}
      {response.session_check ? <BgpSessionChecklistCard session={response.session_check} /> : null}

      {/* Forward / Return & ECMP Branch Controls */}
      {forwardBranches.length > 0 || returnBranches.length > 0 ? (
        <div class="hop-timeline" style="justify-content:space-between;">
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
            <span class={response.accepted ? "pill pill-ok" : "pill pill-err"}>
              {response.accepted ? "ACCEPTED / DELIVERED" : "DROPPED / OBSTRUCTED"}
            </span>
            <span class="pill mono">Epistemic: {response.epistemic_verdict}</span>
            <button
              type="button"
              class={passTab === "forward" ? "lens-pill active" : "lens-pill"}
              onClick={() => {
                setPassTab("forward");
                setBranchIdx(0);
              }}
            >
              Forward ECMP ({forwardBranches.length})
            </button>
            {returnBranches.length > 0 ? (
              <button
                type="button"
                class={passTab === "return" ? "lens-pill active" : "lens-pill"}
                onClick={() => {
                  setPassTab("return");
                  setBranchIdx(0);
                }}
              >
                Return Path ({returnBranches.length}){response.asymmetric_return ? " ⚠" : ""}
              </button>
            ) : null}
            {activeBranches.length > 1
              ? activeBranches.map((b, idx) => (
                  <button
                    key={idx}
                    type="button"
                    class={idx === clampedBranchIdx ? "hop-step is-active" : "hop-step"}
                    onClick={() => setBranchIdx(idx)}
                  >
                    Branch {idx + 1} ({b.disposition ?? "PATH"})
                  </button>
                ))
              : null}
          </div>

          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
            {onUnfoldTransit && transitList.length > 0 ? (
              <button
                type="button"
                class="btn-ghost btn-sm"
                onClick={() => onUnfoldTransit(transitList)}
              >
                ⊞ Unfold Transit Cone ({transitList.length})
              </button>
            ) : null}
            {isolateHref ? (
              <a class="btn btn-ghost btn-sm" href={isolateHref} data-testid="isolate-path-link">
                ◎ Isolate Path
              </a>
            ) : null}
          </div>
        </div>
      ) : null}

      {/* 6-Field Hop Cards */}
      {activeHops.length > 0 ? (
        <div class="reach-hops-grid" style="margin-top:10px;">
          {activeHops.map((hop, idx) => (
            <HopDecisionCard
              key={`${hop.node}-${idx}`}
              hop={hop}
              hopNumber={idx + 1}
              {...(onFocusNode ? { onFocusNode } : {})}
              {...(onOpenProvenance ? { onOpenProvenance } : {})}
            />
          ))}
        </div>
      ) : null}
    </div>
  );
}
