export interface AssertionRuleWire {
  kind: string;
  question: string;
  target_nodes?: string[];
  params?: Record<string, unknown> | null;
  expect?: Record<string, unknown> | null;
  sample_rows?: Array<Record<string, unknown>>;
  total_rows?: number;
}

export interface AssertionDiagnosisWire {
  failure_kind?: string;
  blame?: {
    device?: string;
    interface?: string;
    vrf?: string;
    rule_name?: string;
    rule_seq?: string | number;
    line?: string | number | null;
  } | null;
  zero_row_stage?: { stage?: string; explanation?: string } | null;
  witness?: {
    src_node?: string;
    src_ip?: string;
    dst_ip?: string;
    protocol?: string;
    dst_port?: number;
  } | null;
}

export interface AssertionItemWire {
  name?: string;
  category?: string;
  tags?: string[];
  passed?: boolean;
  severity?: string;
  summary?: string;
  details?: string;
  expected?: string;
  actual?: string;
  diagnosis?: AssertionDiagnosisWire | null;
  rule?: AssertionRuleWire | null;
}

export const ASSERTION_PILLARS: ReadonlyArray<[string, string]> = [
  ["routing", "Routing"],
  ["reachability", "Reachability"],
  ["security", "Security"],
  ["resiliency", "Resiliency"],
  ["fabric_overlay", "Fabric & Overlay"],
  ["cloud_wan", "Cloud & WAN"],
  ["hygiene", "Hygiene"],
];

export const ASSERTION_PERSONAS: ReadonlyArray<[string, string]> = [
  ["enterprise", "Enterprise"],
  ["service_provider", "Service Provider"],
  ["hyperscaler", "Hyperscaler"],
];

export const ASSERTION_TECH_TAGS: ReadonlyArray<[string, string]> = [
  ["bgp_peering", "BGP & Peering"],
  ["route_leak_rpki", "Route-Leak & RPKI"],
  ["igp_convergence", "IGP & Convergence"],
  ["route_policy", "Route Policy"],
  ["zero_trust", "Zero-Trust"],
  ["firewall_acl_nat", "Firewall, ACL & NAT"],
  ["copp_hardening", "CoPP & Hardening"],
  ["spof_blast_radius", "SPOF & Blast Radius"],
  ["ha_mlag_fhrp", "HA, MLAG & FHRP"],
  ["bfd_recovery_slo", "BFD & Recovery SLO"],
  ["clos_ecmp", "Clos & ECMP"],
  ["evpn_vxlan", "EVPN & VXLAN"],
  ["mpls_sr_srv6", "MPLS, SR-TE & SRv6"],
  ["mtu_pmtud", "MTU & PMTUD"],
  ["multicast_mvpn", "Multicast & MVPN"],
  ["multi_cloud", "Multi-Cloud"],
  ["sdwan_wan", "SD-WAN & Tunnels"],
  ["config_epistemic", "Config & Epistemic"],
];

const PMAP: Record<string, string> = Object.fromEntries(ASSERTION_PILLARS);
const TMAP: Record<string, string> = Object.fromEntries([
  ...ASSERTION_PERSONAS,
  ...ASSERTION_TECH_TAGS,
]);
const PSET = new Set(ASSERTION_PERSONAS.map(([s]) => s));
const ACRO = new Set(
  "acl,bfd,bgp,cde,clos,copp,dmvpn,ecmp,evpn,fhrp,gre,gtsm,ha,hsrp,igp,ip,ipsec,ipv4,ipv6,isis,l2,l3,l3vpn,ldp,lo0,md5,mlag,mpls,mtu,mvpn,nac,nat,nat64,nfv,ospf,pbr,pci,pim,pmtud,qos,rib,rpki,rsvp,sdwan,sla,slo,snmp,sp,spof,sr,srv6,ssh,stp,tacacs,tcam,tcp,udp,vip,vlan,vpc,vpn,vrf,vrrp,vxlan,wan".split(
    ",",
  ),
);

const RULE_KIND_LABELS: Record<string, string> = {
  scenario_check: "Scenario Check",
  audit_suite: "Audit Suite",
  custom_suite: "Custom Audit",
  attached_suite: "Attached Suite",
  builtin: "Built-In",
};

const SKIP_PARAM_KEYS = new Set(["name", "category", "severity", "tags", "description"]);

export function escHtml(s: unknown): string {
  return String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function titleSlug(raw: string): string {
  return (
    String(raw || "")
      .split(/[_\-\s/]+/)
      .filter(Boolean)
      .map((w) => {
        const l = w.toLowerCase();
        return ACRO.has(l) ? l.toUpperCase() : l.charAt(0).toUpperCase() + l.slice(1);
      })
      .join(" ") || "General"
  );
}

export function formatPillarLabel(s: string): string {
  return PMAP[String(s || "").toLowerCase()] ?? titleSlug(s);
}

export function formatTagLabel(s: string): string {
  return TMAP[String(s || "").toLowerCase()] ?? titleSlug(s);
}

export function normalizePillar(raw: string | undefined): string {
  const c = String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/[-\s]+/g, "_");
  if (PMAP[c]) return c;
  if (
    /^(rib_convergence|bgp|ospf|isis|routing_igp|policy_verification|policy|obstruction_diagnosis|route_leak|rpki)$/.test(
      c,
    )
  ) {
    return "routing";
  }
  if (/^(reachability_positive|bidirectional|load_balancer_nfv|forwarding|services)$/.test(c)) {
    return "reachability";
  }
  if (/^(reachability_negative|zero_trust|filter_verification|tcam)$/.test(c)) {
    return "security";
  }
  if (/^(failover|ha|switching|perturbation_resiliency|perturbation_remediation)$/.test(c)) {
    return "resiliency";
  }
  if (
    /^(hyperscaler_clos|hyperscaler|evpn_vxlan|overlay|multipath|sp_core|sp_mpls|mpls|sp_l3vpn|srv6_nat64|srv6|ipv6|multicast)$/.test(
      c,
    )
  ) {
    return "fabric_overlay";
  }
  return /^(multi_cloud|cloud|wan_overlay|tunnels|sdwan)$/.test(c) ? "cloud_wan" : "hygiene";
}

export function normalizeAssertionTags(item: AssertionItemWire, pillar: string): string[] {
  const out: string[] = [];
  const add = (t: string): void => {
    if (t && !out.includes(t)) out.push(t);
  };
  if (Array.isArray(item.tags)) {
    for (const t of item.tags) {
      add(
        String(t || "")
          .trim()
          .toLowerCase()
          .replace(/[-\s/]+/g, "_"),
      );
    }
  }
  const rc = String(item.category || "")
    .trim()
    .toLowerCase()
    .replace(/[-\s]+/g, "_");
  if (rc && rc !== pillar && !/^(scenario|custom|audit)$/.test(rc)) {
    if (rc === "sp_mpls") {
      add("service_provider");
      add("mpls_sr_srv6");
    } else if (rc === "enterprise_campus") {
      add("enterprise");
    } else if (rc === "hyperscaler_clos") {
      add("hyperscaler");
      add("clos_ecmp");
    } else {
      add(rc);
    }
  }
  return out;
}

function fmtVal(v: unknown): string {
  if (v === null || v === undefined) return "—";
  if (Array.isArray(v)) {
    return v.every((x) => x === null || typeof x !== "object")
      ? v.map((x) => (x == null ? "—" : String(x))).join(", ")
      : JSON.stringify(v);
  }
  return typeof v === "object" ? JSON.stringify(v) : String(v);
}

/** Renders the structured Rule Definition + Observed Witness Rows table for an assertion. */
export function renderAssertionRuleBox(rule: AssertionRuleWire | null | undefined): string {
  if (!rule?.question) return "";
  const nodes = Array.isArray(rule.target_nodes) ? rule.target_nodes : [];
  const scopeHtml =
    nodes.length === 0
      ? '<span class="muted">Scope: fleet-wide</span>'
      : '<span class="muted">Scope:</span>' +
        nodes
          .slice(0, 6)
          .map(
            (d) =>
              `<button type="button" class="drill-chip mono" data-drill-kind="device" data-drill-name="${escHtml(d)}" data-drill-device="${escHtml(d)}">${escHtml(d)}</button>`,
          )
          .join("") +
        (nodes.length > 6 ? `<span class="muted">+${nodes.length - 6}</span>` : "");

  const wbBtn =
    rule.kind !== "audit_suite" && rule.kind !== "custom_suite"
      ? `<button type="button" class="btn-ghost btn-sm" data-open-workbench="${escHtml(
          JSON.stringify({ question: rule.question, nodes, params: rule.params ?? {} }),
        )}">▶ Open in Workbench</button>`
      : "";

  const pairs: Array<[string, string]> = [];
  if (rule.params && typeof rule.params === "object" && !Array.isArray(rule.params)) {
    for (const [k, v] of Object.entries(rule.params)) {
      if (!SKIP_PARAM_KEYS.has(k) && v !== null && v !== undefined) {
        pairs.push([k, fmtVal(v)]);
      }
    }
  }
  if (rule.expect && typeof rule.expect === "object" && Object.keys(rule.expect).length > 0) {
    pairs.push(["Expect Predicate", fmtVal(rule.expect)]);
  }
  const kvHtml =
    pairs.length > 0
      ? `<div class="kv-grid" style="margin-top:6px;">${pairs
          .map(
            ([k, v]) =>
              `<span class="kv-key mono">${escHtml(k)}</span><span class="kv-val mono">${escHtml(v)}</span>`,
          )
          .join("")}</div>`
      : "";

  const rows = Array.isArray(rule.sample_rows) ? rule.sample_rows : [];
  let tblHtml = "";
  if (rows.length > 0) {
    const colSet = new Set<string>();
    for (const r of rows.slice(0, 8)) {
      if (r && typeof r === "object") {
        for (const k of Object.keys(r)) colSet.add(k);
      }
    }
    const cols = [...colSet].sort().slice(0, 8);
    const shown = Math.min(rows.length, 8);
    const total = Math.max(Number(rule.total_rows) || shown, shown);
    tblHtml =
      `<div class="assert-witness-caption">Observed Witness Rows (${shown} of ${total})</div>` +
      `<div style="overflow-x:auto;"><table class="data-table assert-witness-table" data-testid="assertion-witness-table">` +
      `<thead><tr>${cols.map((c) => `<th class="mono">${escHtml(c)}</th>`).join("")}</tr></thead>` +
      `<tbody>${rows
        .slice(0, 8)
        .map(
          (r) =>
            `<tr>${cols.map((c) => `<td class="mono">${escHtml(fmtVal(r?.[c]))}</td>`).join("")}</tr>`,
        )
        .join("")}</tbody></table></div>`;
  }

  return (
    `<div class="assert-rule-box" data-testid="assertion-rule-box">` +
    `<div class="assert-rule-head"><div class="assert-facet-group">` +
    `<span class="pill">${escHtml(RULE_KIND_LABELS[rule.kind] ?? "Rule")}</span>` +
    `<span class="pill pill-accent mono">${escHtml(rule.question)}</span>` +
    `${scopeHtml}</div>${wbBtn}</div>${kvHtml}${tblHtml}</div>`
  );
}

/** Renders the root-cause diagnosis card for a failing assertion. */
export function renderAssertionDiagnosis(d: AssertionDiagnosisWire | null | undefined): string {
  if (!d?.failure_kind) return "";
  const b = d.blame;
  const z = d.zero_row_stage;
  const w = d.witness;
  const bc = b?.device
    ? `<button type="button" class="drill-chip mono" data-drill-kind="${b.rule_name ? "acl" : "device"}" data-drill-name="${escHtml(b.rule_name || b.device)}" data-drill-device="${escHtml(b.device)}">${escHtml(
        `📍 ${b.device}${b.interface ? ` [${b.interface}]` : ""}${b.vrf ? ` · VRF ${b.vrf}` : ""}${b.rule_name ? ` · ${b.rule_name}` : ""}${b.rule_seq ? ` seq ${b.rule_seq}` : ""}${b.line != null ? ` :L${b.line}` : ""}`,
      )}</button>`
    : "";
  const rb = w
    ? `<button type="button" class="btn btn-sm" data-replay-witness="${escHtml(JSON.stringify(w))}">▶ Replay on Topology Canvas</button>`
    : "";
  const zh = z
    ? `<div class="status-banner is-warn" data-testid="zero-row-disambiguation" style="margin:6px 0;"><div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;"><span class="pill pill-warn mono">${escHtml(z.stage || "zero_rows")}</span><span>${escHtml(z.explanation || "")}</span></div></div>`
    : "";
  const ws = w
    ? `<div class="mono muted" style="font-size:11.5px;margin-top:4px;">Witness: ${escHtml(w.src_node ? `${w.src_node} ` : "")}${escHtml(w.src_ip || "?")} → ${escHtml(w.dst_ip || "?")}${w.protocol ? ` (${escHtml(String(w.protocol).toUpperCase())}${w.dst_port ? `/${escHtml(String(w.dst_port))}` : ""})` : ""}</div>`
    : "";
  return `<div class="assertion-diagnosis-box" data-testid="assertion-diagnosis-card"><div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:6px;"><div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;"><span class="pill pill-err mono" data-testid="assertion-failure-kind" style="font-weight:700;">${escHtml(d.failure_kind)}</span>${bc}</div>${rb}</div>${zh}${ws}</div>`;
}

/** Synchronizes Row 1 + Row 2 facet bars and returns enriched assertion entries. */
export function buildEnrichedAssertions(items: AssertionItemWire[]): Array<{
  item: AssertionItemWire;
  passed: boolean;
  pillar: string;
  pillarLabel: string;
  tags: string[];
  blob: string;
}> {
  return items
    .slice()
    .sort((a, b) => Number(Boolean(a.passed)) - Number(Boolean(b.passed)))
    .map((item) => {
      const passed = Boolean(item.passed);
      const pillar = normalizePillar(item.category);
      const pillarLabel = formatPillarLabel(pillar);
      const tags = normalizeAssertionTags(item, pillar);
      return {
        item,
        passed,
        pillar,
        pillarLabel,
        tags,
        blob: `${item.name || ""} ${pillar} ${pillarLabel} ${tags.join(" ")} ${tags.map(formatTagLabel).join(" ")} ${item.diagnosis?.blame?.device || ""} ${item.summary || ""}`.toLowerCase(),
      };
    });
}

export function isPersonaTag(tag: string): boolean {
  return PSET.has(tag);
}

/** Builds the Question Workbench deep-link URL for a rule payload JSON string. */
export function buildWorkbenchRuleUrl(snapshotId: string, payloadJson: string): string | null {
  try {
    const parsed = JSON.parse(payloadJson) as {
      question?: string;
      nodes?: string[];
      params?: Record<string, unknown>;
    };
    const qs = new URLSearchParams({ snapshot: snapshotId, tab: "workbench" });
    if (parsed.question) qs.set("question", String(parsed.question));
    if (Array.isArray(parsed.nodes) && parsed.nodes.length > 0) {
      qs.set("nodes", parsed.nodes.join(","));
    }
    if (parsed.params && typeof parsed.params === "object") {
      for (const [k, v] of Object.entries(parsed.params)) {
        if (v === null || v === undefined || k === "nodes") continue;
        if (Array.isArray(v)) qs.set(k, v.map(String).join(","));
        else if (typeof v !== "object") qs.set(k, String(v));
      }
    }
    return `/?${qs.toString()}`;
  } catch {
    return null;
  }
}

export interface StreamingScanConfig {
  startBtnId: string;
  extraTriggerBtnIds?: string[];
  cancelBtnId: string;
  wrapId: string;
  statusId: string;
  pctId: string;
  barId: string;
  kind: string;
  snapshot: string;
  snapApi: (suffix: string) => string;
  onDone?: (job: Record<string, unknown>) => void;
}

export interface FleetScanController {
  start: () => Promise<void>;
  cancel: () => Promise<void>;
  isRunning: () => boolean;
}

const boundScanControllers = new Map<string, FleetScanController>();

/** Initializes the unified live progress bar + Cancel controller for streaming full-fleet scans. */
export function initFleetScanProgress(cfg: StreamingScanConfig): FleetScanController | null {
  const byId = (id: string) => document.getElementById(id);
  const startBtn = byId(cfg.startBtnId) as HTMLButtonElement | null;
  if (!(startBtn && cfg.snapshot)) return null;
  const extraBtns = (cfg.extraTriggerBtnIds ?? [])
    .map((id) => byId(id) as HTMLButtonElement | null)
    .filter((el): el is HTMLButtonElement => el !== null);
  const allTriggerBtns = [startBtn, ...extraBtns];
  const cancelBtn = byId(cfg.cancelBtnId);
  const wrap = byId(cfg.wrapId);
  const statusEl = byId(cfg.statusId);
  const pctEl = byId(cfg.pctId);
  const barEl = byId(cfg.barId);
  let activeJobId: string | null = null;
  let pollTimer: ReturnType<typeof setTimeout> | null = null;

  const setTriggersDisabled = (disabled: boolean) => {
    for (const btn of allTriggerBtns) btn.disabled = disabled;
  };
  const stopPolling = () => {
    if (pollTimer) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
  };
  const updateUi = (job: Record<string, unknown>) => {
    if (wrap) wrap.style.display = "";
    const pct = Number(job.pct ?? 0);
    if (pctEl) pctEl.textContent = `${pct}%`;
    if (barEl) barEl.style.width = `${pct}%`;
    if (statusEl) {
      const secs = (Number(job.elapsed_ms ?? 0) / 1000).toFixed(1);
      const processed = Number(job.processed ?? 0);
      const total = Number(job.total ?? 0);
      const findings = Number(job.findings_so_far ?? 0);
      const status = String(job.status ?? "");
      statusEl.textContent =
        status === "running"
          ? `Scanning ${processed} / ${total} devices · ${findings} findings so far · ${secs}s`
          : `${status}: ${processed} / ${total} devices in ${secs}s`;
    }
  };

  const cancel = async () => {
    if (!activeJobId) return;
    stopPolling();
    try {
      await fetch(cfg.snapApi(`/scans/${encodeURIComponent(activeJobId)}`), { method: "DELETE" });
    } catch {
      /* ignore cancel error */
    }
    activeJobId = null;
    setTriggersDisabled(false);
    if (cancelBtn) cancelBtn.style.display = "none";
    if (statusEl) statusEl.textContent = "Scan cancelled.";
  };

  const start = async () => {
    if (activeJobId) return;
    stopPolling();
    setTriggersDisabled(true);
    if (cancelBtn) cancelBtn.style.display = "";
    if (wrap) wrap.style.display = "";
    if (pctEl) pctEl.textContent = "0%";
    if (barEl) barEl.style.width = "0%";
    if (statusEl) statusEl.textContent = "Starting streaming fleet scan...";
    try {
      const res = await fetch(cfg.snapApi(`/scans/${cfg.kind}`), { method: "POST" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const job = (await res.json()) as Record<string, unknown>;
      activeJobId = String(job.job_id ?? "");
      updateUi(job);
      const poll = async () => {
        if (!activeJobId) return;
        try {
          const pr = await fetch(cfg.snapApi(`/scans/${encodeURIComponent(activeJobId)}`));
          if (!pr.ok) throw new Error(`HTTP ${pr.status}`);
          const cur = (await pr.json()) as Record<string, unknown>;
          updateUi(cur);
          if (cur.status === "running") {
            pollTimer = setTimeout(poll, 450);
          } else {
            activeJobId = null;
            setTriggersDisabled(false);
            if (cancelBtn) cancelBtn.style.display = "none";
            if (cur.status === "completed") cfg.onDone?.(cur);
          }
        } catch (err) {
          activeJobId = null;
          setTriggersDisabled(false);
          if (cancelBtn) cancelBtn.style.display = "none";
          if (statusEl) {
            statusEl.textContent = `Scan error: ${err instanceof Error ? err.message : String(err)}`;
          }
        }
      };
      if (job.status === "running") pollTimer = setTimeout(poll, 350);
      else {
        activeJobId = null;
        setTriggersDisabled(false);
        if (cancelBtn) cancelBtn.style.display = "none";
        if (job.status === "completed") cfg.onDone?.(job);
      }
    } catch (err) {
      activeJobId = null;
      setTriggersDisabled(false);
      if (cancelBtn) cancelBtn.style.display = "none";
      if (statusEl) {
        statusEl.textContent = `Failed to start scan: ${err instanceof Error ? err.message : String(err)}`;
      }
    }
  };

  cancelBtn?.addEventListener("click", () => {
    void cancel();
  });
  startBtn.addEventListener("click", () => {
    void start();
  });

  const controller: FleetScanController = {
    start,
    cancel,
    isRunning: () => activeJobId !== null,
  };
  boundScanControllers.set(`${cfg.snapshot}:${cfg.kind}`, controller);
  return controller;
}

/** Binds bounded-RAM streaming fleet scan controls (Fleet Health & Assertions). */
export function bindStreamingFleetScan(cfg: StreamingScanConfig): void {
  const isLazyAssertions =
    cfg.kind === "assertions" &&
    document.getElementById("assertions-view")?.getAttribute("data-lazy-fleet") === "true";
  if (isLazyAssertions) {
    initFleetScanProgress({
      ...cfg,
      extraTriggerBtnIds: [...(cfg.extraTriggerBtnIds ?? []), "assertions-rerun-btn"],
    });
  } else {
    initFleetScanProgress(cfg);
  }
}

export interface AssertionsTabDeps {
  snapshot: string;
  snapApi: (suffix: string) => string;
  postJson: (url: string, body: unknown) => Promise<Response>;
  loadJson: (id: string) => unknown;
  pill: (text: string) => string;
  kvGrid: (pairs: Array<[string, string]>, style?: string) => string;
  renderJsonOrTextDetails: (details: unknown, label: string) => string;
}

/** Wires the Assertions tab: two-tier facet filters, rule/witness rendering, attached suites, and custom audit. */
export function initAssertionsTab(deps: AssertionsTabDeps): void {
  const byId = (id: string) => document.getElementById(id);
  const view = byId("assertions-view");
  if (!view) return;
  let activeF = "all";
  let activeT = "";
  let searchQ = "";
  const sIn = byId("assertions-search-input") as HTMLInputElement | null;
  const syncCls = () => {
    view.querySelectorAll("[data-assert-filter]").forEach((p) => {
      p.classList.toggle("active", p.getAttribute("data-assert-filter") === activeF);
    });
    view.querySelectorAll("[data-assert-tag]").forEach((p) => {
      p.classList.toggle(
        "active",
        Boolean(activeT) && p.getAttribute("data-assert-tag") === activeT,
      );
    });
  };
  const applyAssertFilter = () => {
    const q = searchQ.trim().toLowerCase();
    view.querySelectorAll<HTMLElement>(".assertion-row").forEach((r) => {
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
      r.style.display = show ? "" : "none";
    });
  };
  view.addEventListener("click", (ev) => {
    const target = ev.target as HTMLElement | null;
    if (!target) return;
    const fb = target.closest("[data-assert-filter]");
    if (fb && view.contains(fb)) {
      ev.preventDefault();
      activeF = fb.getAttribute("data-assert-filter") || "all";
      syncCls();
      applyAssertFilter();
      return;
    }
    const tb = target.closest("[data-assert-tag], [data-assert-tag-chip]");
    if (tb && view.contains(tb)) {
      ev.preventDefault();
      const s = (
        tb.getAttribute("data-assert-tag") ||
        tb.getAttribute("data-assert-tag-chip") ||
        ""
      ).toLowerCase();
      activeT = activeT === s ? "" : s;
      syncCls();
      applyAssertFilter();
      return;
    }
    const wb = target.closest("[data-open-workbench]");
    if (wb && deps.snapshot) {
      ev.preventDefault();
      const u = buildWorkbenchRuleUrl(
        deps.snapshot,
        wb.getAttribute("data-open-workbench") || "{}",
      );
      if (u) window.location.href = u;
      return;
    }
    const btn = target.closest("[data-replay-witness]");
    if (!(btn && deps.snapshot)) return;
    ev.preventDefault();
    const raw = btn.getAttribute("data-replay-witness") || "";
    try {
      window.sessionStorage?.setItem("hc_replay_witness", raw);
      const w = JSON.parse(raw) as Record<string, unknown>;
      const qs = new URLSearchParams({ snapshot: deps.snapshot, tab: "topology" });
      if (w.src_ip || w.src_node) qs.set("reach_src", String(w.src_ip || w.src_node));
      if (w.dst_ip) qs.set("reach_dst", String(w.dst_ip));
      if (w.protocol) qs.set("reach_proto", String(w.protocol));
      if (w.dst_port) qs.set("reach_port", String(w.dst_port));
      window.location.href = `/?${qs.toString()}`;
    } catch {
      window.location.href = `/?snapshot=${encodeURIComponent(deps.snapshot)}&tab=topology`;
    }
  });
  sIn?.addEventListener("input", () => {
    searchQ = sIn.value || "";
    applyAssertFilter();
  });
  const tBtn = (cls: string, s: string, l: string, c: number) =>
    `<button type="button" class="facet-tag-pill${cls}${activeT === s ? " active" : ""}" data-assert-tag="${escHtml(s)}">${escHtml(l)} (${c})</button>`;
  const syncFacets = (en: ReturnType<typeof buildEnrichedAssertions>) => {
    const tot = en.length;
    const fc = en.filter((e) => !e.passed).length;
    const pC: Record<string, number> = {};
    const tC: Record<string, number> = {};
    en.forEach((e) => {
      pC[e.pillar] = (pC[e.pillar] || 0) + 1;
      e.tags.forEach((t) => {
        tC[t] = (tC[t] || 0) + 1;
      });
    });
    const bar = byId("assertions-filter-bar");
    if (bar) {
      bar.innerHTML = [
        `<button type="button" class="lens-pill${activeF === "all" ? " active" : ""}" data-assert-filter="all">All (${tot})</button>`,
        `<button type="button" class="lens-pill${fc ? " facet-pill-fail" : " is-zero"}${activeF === "failed" ? " active" : ""}" data-assert-filter="failed">Failed Only (${fc})</button>`,
        ...ASSERTION_PILLARS.map(
          ([s, l]) =>
            `<button type="button" class="lens-pill${!pC[s] ? " is-zero" : ""}${activeF === s ? " active" : ""}" data-assert-filter="${s}">${escHtml(l)} (${pC[s] || 0})</button>`,
        ),
      ].join("");
    }
    const pg = byId("assertions-persona-facets");
    if (pg) {
      pg.innerHTML =
        `<span class="assert-facet-group-label">Personas</span>` +
        ASSERTION_PERSONAS.map(([s, l]) =>
          tBtn(` facet-persona-pill${!tC[s] ? " is-zero" : ""}`, s, l, tC[s] || 0),
        ).join("");
    }
    const dg = byId("assertions-domain-facets");
    if (dg) {
      const seen = new Set<string>();
      const btns: string[] = [];
      ASSERTION_TECH_TAGS.forEach(([s, l]) => {
        if (tC[s]) {
          seen.add(s);
          btns.push(tBtn("", s, l, tC[s]));
        }
      });
      Object.keys(tC)
        .sort()
        .forEach((s) => {
          if (tC[s] && !isPersonaTag(s) && !seen.has(s))
            btns.push(tBtn("", s, formatTagLabel(s), tC[s]));
        });
      if (activeT && !isPersonaTag(activeT) && !tC[activeT]) activeT = "";
      dg.innerHTML = `<span class="assert-facet-group-label">Focus Tags</span>${btns.join("")}`;
    }
  };
  const renderPayload = (payload: { assertions?: AssertionItemWire[] }, sourceLabel?: string) => {
    const en = buildEnrichedAssertions(
      Array.isArray(payload?.assertions) ? payload.assertions : [],
    );
    syncFacets(en);
    const tot = en.length;
    const pc = en.filter((a) => a.passed).length;
    const fc = tot - pc;
    const setT = (id: string, v: string | number) => {
      const el = byId(id);
      if (el) el.textContent = String(v);
    };
    setT("assert-kpi-total", tot);
    setT("assert-kpi-passed", pc);
    setT("assert-kpi-failed", fc);
    setT("assert-kpi-rate", `${tot === 0 ? 100 : Math.round((pc * 100) / tot)}%`);
    if (sourceLabel) setT("assertions-source-pill", sourceLabel);
    const listEl = byId("assertions-list");
    if (!listEl) return;
    listEl.innerHTML = en
      .map(({ item, passed, pillar, pillarLabel, tags, blob }) => {
        const chips = tags
          .map(
            (t) =>
              `<button type="button" class="assert-tag-chip${isPersonaTag(t) ? " is-persona" : ""}" data-assert-tag-chip="${escHtml(t)}">${escHtml(formatTagLabel(t))}</button>`,
          )
          .join("");
        const ruleHtml =
          (item.rule ? renderAssertionRuleBox(item.rule) : "") +
          deps.renderJsonOrTextDetails(item.details, "witness");
        return `<div class="assertion-row ${passed ? "is-pass" : "is-fail"}" data-assert-cat="${escHtml(pillar)}" data-assert-tags="${escHtml(tags.join(","))}" data-assert-passed="${passed}" data-assert-search="${escHtml(blob)}"><div class="assertion-row-head"><div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;"><span class="pill ${passed ? "pill-ok assertion-badge-pass" : "pill-err assertion-badge-fail"}">${passed ? "PASS" : "FAIL"}</span><strong style="font-size:13.5px;">${escHtml(item.name || "")}</strong><span class="pill pill-accent assert-pillar-badge" data-pillar="${escHtml(pillar)}">${escHtml(pillarLabel)}</span>${deps.pill(item.severity || "info")}${chips}</div><span class="muted" style="font-size:12px;">${escHtml(item.summary || "")}</span></div>${!passed && item.diagnosis ? renderAssertionDiagnosis(item.diagnosis) : ""}<details class="assertion-details"${passed ? "" : " open"}><summary class="muted" style="cursor:pointer;font-size:11.5px;margin-top:6px;">Rule Definition, Witness & Expected vs. Actual</summary>${deps.kvGrid(
          [
            ["Expected", item.expected || "—"],
            ["Actual", item.actual || "—"],
          ],
          "margin:8px 0;",
        )}${ruleHtml}</details></div>`;
      })
      .join("");
    applyAssertFilter();
  };

  const loadServerAssertions = async () => {
    if (!deps.snapshot) return;
    try {
      const res = await fetch(deps.snapApi("/assertions"));
      if (!res.ok) return;
      const payload = (await res.json()) as { assertions?: AssertionItemWire[] };
      if (Array.isArray(payload?.assertions)) renderPayload(payload, "Live Server API");
    } catch {
      /* ignore */
    }
  };
  const ssrAssertions = deps.loadJson("studio-assertions-data");
  if (!Array.isArray(ssrAssertions) || ssrAssertions.length === 0) loadServerAssertions();
  const isLazyFleet = view.getAttribute("data-lazy-fleet") === "true";
  byId("assertions-rerun-btn")?.addEventListener("click", () => {
    if (!isLazyFleet) {
      void loadServerAssertions();
      return;
    }
    const existing = boundScanControllers.get(`${deps.snapshot}:assertions`);
    if (existing) {
      void existing.start();
      return;
    }
    const fallback = initFleetScanProgress({
      startBtnId: "btn-scan-fleet-assertions",
      extraTriggerBtnIds: ["assertions-rerun-btn"],
      cancelBtnId: "btn-cancel-assertions-scan",
      wrapId: "assertions-scan-progress",
      statusId: "assertions-scan-status",
      pctId: "assertions-scan-pct",
      barId: "assertions-scan-bar",
      kind: "assertions",
      snapshot: deps.snapshot,
      snapApi: deps.snapApi,
      onDone: (job) => {
        const resp = job.assertions as { assertions?: AssertionItemWire[] } | undefined;
        if (resp && Array.isArray(resp.assertions)) {
          renderPayload(resp, "Full-Fleet Streaming Scan");
        }
      },
    });
    if (fallback) void fallback.start();
    else void loadServerAssertions();
  });

  const suitesCard = byId("attached-suites-card");
  const suitesList = byId("attached-suites-list");
  const suitesCount = byId("attached-suites-count");
  const suitesStatus = byId("attached-suites-status");
  const suitesNodesInput = byId("attached-suite-nodes") as HTMLInputElement | null;
  const runAttachedSuite = async (suiteId: string, label: string) => {
    if (!deps.snapshot) return;
    if (suitesStatus) {
      suitesStatus.style.color = "var(--muted)";
      suitesStatus.textContent = `Evaluating ${label}...`;
    }
    const rawNodes = (suitesNodesInput?.value || "").trim();
    const nodes = rawNodes
      ? rawNodes
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      : [];
    try {
      const res = await deps.postJson(deps.snapApi("/assertions/run"), {
        suite_id: suiteId,
        nodes,
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const payload = (await res.json()) as {
        assertions?: AssertionItemWire[];
        passed?: boolean;
        passed_count?: number;
        failed_count?: number;
        total?: number;
      };
      if (Array.isArray(payload.assertions)) renderPayload(payload, `Suite: ${label}`);
      if (suitesStatus) {
        suitesStatus.style.color = payload.passed ? "var(--ok)" : "var(--warn)";
        suitesStatus.textContent = `${label}: ${payload.passed_count}/${payload.total} passed (${payload.failed_count} failed)`;
      }
    } catch (err) {
      if (suitesStatus) {
        suitesStatus.style.color = "var(--err)";
        suitesStatus.textContent = `Suite error: ${err instanceof Error ? err.message : String(err)}`;
      }
    }
  };
  if (suitesCard && suitesList && deps.snapshot) {
    fetch(deps.snapApi("/assertions/suites"))
      .then((r) => (r.ok ? r.json() : []))
      .then(
        (
          suites: Array<{
            id: string;
            name: string;
            description?: string;
            path?: string;
            rule_count?: number;
          }>,
        ) => {
          if (!(Array.isArray(suites) && suites.length)) return;
          const totalRules = suites.reduce((acc, s) => acc + (s.rule_count || 0), 0);
          if (suitesCount) {
            suitesCount.textContent = `${suites.length} suite${suites.length === 1 ? "" : "s"} · ${totalRules} rules`;
          }
          suitesList.innerHTML = suites
            .map(
              (s) =>
                `<button type="button" class="drill-chip mono" data-run-suite-id="${escHtml(s.id)}" data-run-suite-name="${escHtml(s.name)}" title="${escHtml(s.description || s.path || "")}">▶ ${escHtml(s.name)} <span class="muted">(${s.rule_count || 0})</span></button>`,
            )
            .join("");
          suitesCard.style.display = "";
          suitesList.querySelectorAll("[data-run-suite-id]").forEach((btn) => {
            btn.addEventListener("click", () =>
              runAttachedSuite(
                btn.getAttribute("data-run-suite-id") || "",
                btn.getAttribute("data-run-suite-name") || "Suite",
              ),
            );
          });
          byId("btn-run-all-suites")?.addEventListener("click", () =>
            runAttachedSuite("all", `All Attached Suites (${totalRules} rules)`),
          );
        },
      )
      .catch(() => {});
  }

  byId("assertions-custom-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (!deps.snapshot) return;
    const txt = (
      (byId("assertions-custom-json") as HTMLTextAreaElement | null)?.value || ""
    ).trim();
    const statusEl = byId("assertions-custom-status");
    const setStatus = (color: string, msg: string) => {
      if (statusEl) {
        statusEl.style.color = color;
        statusEl.textContent = msg;
      }
    };
    let parsed: unknown;
    try {
      parsed = txt ? JSON.parse(txt) : {};
    } catch (e) {
      setStatus("var(--err)", `Invalid JSON: ${e instanceof Error ? e.message : String(e)}`);
      return;
    }
    setStatus("var(--muted)", "Running audit policy...");
    try {
      let res = await deps.postJson(deps.snapApi("/assertions/run"), { suite: parsed });
      if (res.status === 404) res = await deps.postJson(deps.snapApi("/audit"), parsed);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const payload = (await res.json()) as { assertions?: AssertionItemWire[]; passed?: boolean };
      if (Array.isArray(payload.assertions)) renderPayload(payload, "Custom Audit Policy");
      setStatus(
        "var(--ok)",
        `Evaluated successfully (${payload.passed ? "ALL PASSED" : "FAILURES DETECTED"})`,
      );
    } catch (err) {
      setStatus(
        "var(--err)",
        `Evaluation failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  });
}
