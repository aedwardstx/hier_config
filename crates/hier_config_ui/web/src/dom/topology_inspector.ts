import { mountNeutralModelExplorer } from "./explorer";
import { kvGrid, statusPill } from "./neutral_helpers";
import {
  $,
  $$,
  asArray,
  asRecordArray,
  asStringArray,
  enc,
  escapeHtml,
  getProp,
  type InspectorController,
  isRecord,
  type JsonObj,
  type LabelsMode,
  type ModalController,
  num,
  onClick,
  pill,
  type StudioRuntime,
  section,
  str,
} from "./types";

export function initTopologyProjectionForm(
  runtime: StudioRuntime,
  stage: HTMLElement | null,
): void {
  // Clean URL submission for Topology Projection form (preserves all regex, cohort, group_by, mgmt & CoI params)
  const topoProjectionForm = $("topo-projection-form");
  if (topoProjectionForm instanceof HTMLFormElement) {
    const fieldVal = (form: HTMLFormElement, fieldName: string): string => {
      const el = form.querySelector(`[name="${fieldName}"]`);
      if (el instanceof HTMLInputElement || el instanceof HTMLSelectElement) return el.value;
      return "";
    };
    const fieldChecked = (form: HTMLFormElement, fieldName: string): boolean => {
      const el = form.querySelector(`[name="${fieldName}"]`);
      return el instanceof HTMLInputElement ? el.checked : false;
    };
    const initialNodeRegex = fieldVal(topoProjectionForm, "node_regex").trim();
    const initialCohortRegex = fieldVal(topoProjectionForm, "cohort_regex").trim();
    const clearStaleExpandCohort = (): void => {
      const ecInput = topoProjectionForm.querySelector('[name="expand_cohort"]');
      if (ecInput instanceof HTMLInputElement) ecInput.value = "";
    };
    topoProjectionForm.querySelector('[name="node_regex"]')?.addEventListener("input", (ev) => {
      const cur = ev.currentTarget;
      if (cur instanceof HTMLInputElement && cur.value.trim() !== initialNodeRegex) {
        clearStaleExpandCohort();
      }
    });
    topoProjectionForm.querySelector('[name="cohort_regex"]')?.addEventListener("input", (ev) => {
      const cur = ev.currentTarget;
      if (cur instanceof HTMLInputElement && cur.value.trim() !== initialCohortRegex) {
        clearStaleExpandCohort();
      }
    });
    const submitProjectionForm = (): void => {
      if (typeof topoProjectionForm.requestSubmit === "function") {
        topoProjectionForm.requestSubmit();
      } else {
        topoProjectionForm.submit();
      }
    };
    for (const sel of [
      'select[name="group_by"]',
      'select[name="layout"]',
      'input[name="fold"]',
      'input[name="expand_all"]',
    ]) {
      topoProjectionForm.querySelector(sel)?.addEventListener("change", submitProjectionForm);
    }
    topoProjectionForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      const form = topoProjectionForm;
      const params = new URLSearchParams();
      const snap = fieldVal(form, "snapshot") || str(runtime.meta.snapshot);
      const lens = fieldVal(form, "lens") || str(runtime.meta.lens, "l3_routing");
      const groupBy = fieldVal(form, "group_by");
      const layoutVal = fieldVal(form, "layout");
      const includeMgmt = fieldVal(form, "include_mgmt");
      const foldChecked = fieldChecked(form, "fold");
      const expandAllChecked = fieldChecked(form, "expand_all");
      const nodeRegex = fieldVal(form, "node_regex").trim();
      const cohortRegex = fieldVal(form, "cohort_regex").trim();
      const expandCohortRaw = fieldVal(form, "expand_cohort").trim();
      const regexChanged = nodeRegex !== initialNodeRegex || cohortRegex !== initialCohortRegex;
      const expandCohort = regexChanged ? "" : expandCohortRaw;
      const coiVal = fieldVal(form, "coi").trim();
      const hopsVal = fieldVal(form, "coi_hops") || "2";
      if (snap) params.set("snapshot", snap);
      params.set("tab", "topology");
      params.set("lens", lens);
      if (groupBy) params.set("group_by", groupBy);
      if (layoutVal) params.set("layout", layoutVal);
      if (includeMgmt === "true") params.set("include_mgmt", "true");
      params.set("fold", String(foldChecked));
      if (expandAllChecked) params.set("expand_all", "true");
      if (nodeRegex) params.set("node_regex", nodeRegex);
      if (cohortRegex) params.set("cohort_regex", cohortRegex);
      if (expandCohort && !expandAllChecked && !coiVal) {
        params.set("expand_cohort", expandCohort);
      }
      if (coiVal) {
        params.set("coi", coiVal);
        params.set("coi_hops", hopsVal);
      }
      const nextUrl = `/?${params.toString()}`;
      if (
        typeof window.__hcSwapGraphAjax === "function" &&
        stage?.dataset.renderMode === "canvas"
      ) {
        void window.__hcSwapGraphAjax(params, true).then((ok) => {
          if (!ok) window.location.href = nextUrl;
        });
        return;
      }
      window.location.href = nextUrl;
    });
  }
}

export function initTopologySvgAndInspector(
  runtime: StudioRuntime,
  modals: ModalController,
): InspectorController {
  const { graph } = runtime;
  // 2. Interactive Topology Canvas (Pan, Zoom, Spotlight, Slide-Over Inspector, Hop Playback)
  const stage = $("viz-stage");
  const svgCandidate = stage?.querySelector("svg.viz-svg") || null;
  const svg: SVGSVGElement | null = svgCandidate instanceof SVGSVGElement ? svgCandidate : null;
  const viewport = svg?.querySelector("#viz-viewport") || null;
  const hoverOverlay = svg?.querySelector("#viz-hover-overlay") || null;
  const drawer = $("studio-inspector");
  const drawerTitle = $("inspector-title");
  const drawerSub = $("inspector-sub");
  const drawerBody = $("inspector-body");

  let tx = 0;
  let ty = 0;
  let scale = 1;
  let selectedNodeId: string | null = null;
  let selectedEdgeId: string | null = null;
  let labelsMode: LabelsMode = "auto";
  let isCompactMode = false;

  const isSvgActive = (): boolean => Boolean(svg && stage && stage.dataset.renderMode !== "canvas");

  const updateZoomDeclutter = (): void => {
    if (!svg) return;
    const edgeCount = runtime.graph?.edges?.length || 0;
    svg.classList.toggle(
      "is-zoom-declutter",
      labelsMode === "off" || (labelsMode === "auto" && edgeCount > 24 && scale < 1.15),
    );
  };
  const syncSvgZoomReadout = (): void => {
    if (!isSvgActive()) return;
    const zLabel = $("viz-zoom-pct");
    if (zLabel) zLabel.textContent = `${Math.round(scale * 100)}%`;
  };
  const applySvgDensity = (compact: boolean): void => {
    isCompactMode = compact;
    stage?.classList.toggle("is-compact", compact);
    if (stage) stage.dataset.density = compact ? "compact" : "detailed";
    if (!svg) return;
    $$(".viz-detail-only", svg).forEach((el) => {
      if (el instanceof SVGElement || el instanceof HTMLElement) {
        el.style.display = compact ? "none" : "";
      }
    });
    $$(".viz-node-sub", svg).forEach((el) => {
      if (el instanceof SVGElement || el instanceof HTMLElement) {
        el.style.display = compact || labelsMode === "off" ? "none" : "";
      }
    });
  };
  const applySvgLabels = (mode: LabelsMode): void => {
    labelsMode = mode;
    if (!svg) return;
    svg.dataset.labelsMode = mode;
    updateZoomDeclutter();
    $$(".viz-edge-detail-label, .viz-edge-label", svg).forEach((el) => {
      if (el instanceof SVGElement || el instanceof HTMLElement) {
        if (mode === "off") {
          el.style.display = "none";
          el.style.opacity = "";
        } else if (mode === "on") {
          el.style.display = "";
          el.style.opacity = "1";
        } else {
          el.style.display = "";
          el.style.opacity = "";
        }
      }
    });
    $$(".viz-node-title", svg).forEach((el) => {
      if (el instanceof SVGElement || el instanceof HTMLElement) {
        el.style.display = mode === "off" ? "none" : "";
      }
    });
    $$(".viz-node-sub", svg).forEach((el) => {
      if (el instanceof SVGElement || el instanceof HTMLElement) {
        el.style.display = mode === "off" || isCompactMode ? "none" : "";
      }
    });
  };
  const updateTransform = (): void => {
    if (viewport)
      viewport.setAttribute(
        "transform",
        `translate(${tx.toFixed(1)},${ty.toFixed(1)}) scale(${scale.toFixed(3)})`,
      );
    syncSvgZoomReadout();
    updateZoomDeclutter();
  };
  const initialSvgVb = svg?.viewBox?.baseVal;
  const graphNativeW = initialSvgVb && initialSvgVb.width > 0 ? initialSvgVb.width : 0;
  const graphNativeH = initialSvgVb && initialSvgVb.height > 0 ? initialSvgVb.height : 0;

  const fitCanvas = (initial = false): void => {
    if (!(svg && stage)) {
      tx = 0;
      ty = 0;
      scale = 1;
      updateTransform();
      return;
    }
    const rect = stage.getBoundingClientRect();
    const gw = graphNativeW || svg.viewBox?.baseVal?.width || 0;
    const gh = graphNativeH || svg.viewBox?.baseVal?.height || 0;
    if (gw <= 0 || gh <= 0 || rect.width <= 0 || rect.height <= 0) {
      tx = 0;
      ty = 0;
      scale = 1;
      updateTransform();
      return;
    }
    // Sync SVG viewBox to stage pixel dimensions (1 SVG unit = 1 CSS pixel) so
    // #viz-viewport transform is the SOLE scale — eliminates double-scaling postage stamp.
    svg.setAttribute("viewBox", `0 0 ${rect.width.toFixed(1)} ${rect.height.toFixed(1)}`);
    svg.setAttribute("width", String(Math.round(rect.width)));
    svg.setAttribute("height", String(Math.round(rect.height)));
    const bgRect = svg.querySelector(".viz-bg");
    if (bgRect) {
      bgRect.setAttribute("width", "100%");
      bgRect.setAttribute("height", "100%");
    }

    const padX = Math.max(16, rect.width * 0.04);
    const padTop = 64;
    const padBottom = 46;
    const availW = Math.max(120, rect.width - padX * 2);
    const availH = Math.max(120, rect.height - padTop - padBottom);
    const fitRatio = Math.min(availW / gw, availH / gh);
    const tightFit = Math.max(0.15, Math.min(1.15, fitRatio > 0 ? fitRatio : 1));
    if (initial && tightFit < 0.55) {
      scale = 0.55;
      tx = (rect.width - gw * scale) / 2;
      ty = padTop;
    } else {
      scale = tightFit;
      tx = (rect.width - gw * scale) / 2;
      ty = padTop + (availH - gh * scale) / 2;
    }
    updateTransform();
  };
  const zoomAt = (factor: number, cx: number, cy: number): void => {
    const next = Math.min(3.5, Math.max(0.12, scale * factor));
    const ratio = next / scale;
    tx = cx - (cx - tx) * ratio;
    ty = cy - (cy - ty) * ratio;
    scale = next;
    updateTransform();
  };
  const focusNode = (nodeId: string): void => {
    const node = runtime.graph?.nodes?.find((n) => n.id === nodeId);
    if (!(node && svg)) return;
    const vb = svg.viewBox.baseVal;
    scale = Math.min(2.2, Math.max(scale, 1.15));
    tx = vb.width / 2 - (node.x ?? 0) * scale;
    ty = vb.height / 2 - (node.y ?? 0) * scale;
    updateTransform();
  };
  window.__hcFocusNode = focusNode;

  const clearSpotlight = (): void => {
    if (!svg) return;
    svg.classList.remove("is-spotlight");
    $$(".is-lit, .is-selected", svg).forEach((el) => {
      el.classList.remove("is-lit", "is-selected");
    });
  };
  const litEl = (sel: string, selected = false): void => {
    const el = svg?.querySelector(sel);
    if (el) {
      el.classList.add("is-lit");
      if (selected) el.classList.add("is-selected");
    }
  };
  const spotlightNode = (nodeId: string, sticky: boolean): void => {
    if (!(svg && graph)) return;
    clearSpotlight();
    svg.classList.add("is-spotlight");
    const peers = new Set<string>([nodeId]);
    (graph.edges || []).forEach((e) => {
      if (e.source === nodeId || e.target === nodeId) {
        peers.add(e.source);
        peers.add(e.target);
        litEl(`.viz-edge[data-edge-id="${CSS.escape(e.id)}"]`);
      }
    });
    peers.forEach((pid) => {
      litEl(`.viz-node[data-node-id="${CSS.escape(pid)}"]`, sticky && pid === nodeId);
    });
  };
  const spotlightEdge = (edgeId: string, sticky: boolean): void => {
    const edge = runtime.graph?.edges?.find((e) => e.id === edgeId);
    if (!(svg && edge)) return;
    clearSpotlight();
    svg.classList.add("is-spotlight");
    litEl(`.viz-edge[data-edge-id="${CSS.escape(edge.id)}"]`, sticky);
    [edge.source, edge.target].forEach((pid) => {
      litEl(`.viz-node[data-node-id="${CSS.escape(pid)}"]`);
    });
  };

  const clearHoverOverlay = (): void => {
    if (hoverOverlay) hoverOverlay.innerHTML = "";
  };
  const raiseEdgeToOverlay = (edgeId: string): void => {
    if (!(svg && hoverOverlay && edgeId)) return;
    const edgeEl = svg.querySelector(`.viz-edge[data-edge-id="${CSS.escape(edgeId)}"]`);
    if (!edgeEl) return;
    const clone = edgeEl.cloneNode(true);
    if (!(clone instanceof Element)) return;
    clone.removeAttribute("id");
    clone.classList.add("is-lit");
    clone.setAttribute("pointer-events", "none");
    const pathEl = clone.querySelector(".viz-edge-path");
    if (pathEl) pathEl.setAttribute("stroke-width", "3.6");
    hoverOverlay.innerHTML = "";
    hoverOverlay.appendChild(clone);
  };

  const syncDrawerReserve = (): void => {
    let maxW = 0;
    $$(".inspector-drawer.is-open").forEach((el) => {
      if (!(el instanceof HTMLElement)) return;
      const w = el.offsetWidth || Number.parseInt(el.style.width || "0", 10) || 420;
      if (w > maxW) maxW = w;
    });
    const clamped = maxW > 0 ? Math.min(maxW, Math.max(0, window.innerWidth - 360)) : 0;
    document.documentElement.style.setProperty("--drawer-reserve-w", `${clamped}px`);
    document.body.classList.toggle("has-drawer-open", clamped > 0);
    if (typeof window.__hcCanvasRedraw === "function") {
      window.__hcCanvasRedraw();
      requestAnimationFrame(() => window.__hcCanvasRedraw?.());
    }
  };
  window.__hcSyncDrawerReserve = syncDrawerReserve;
  window.addEventListener("resize", () => {
    if (document.body.classList.contains("has-drawer-open")) syncDrawerReserve();
  });

  const closeDrawer = (): void => {
    selectedNodeId = null;
    selectedEdgeId = null;
    clearHoverOverlay();
    clearSpotlight();
    drawer?.classList.remove("is-open");
    syncDrawerReserve();
  };
  onClick("inspector-close", closeDrawer);

  const bindJumpNodes = (root: ParentNode): void => {
    $$("[data-jump-node]", root).forEach((el) => {
      el.addEventListener("click", () => {
        const target = el.getAttribute("data-jump-node");
        if (target) {
          focusNode(target);
          openDeviceInspector(target);
        }
      });
    });
  };

  const openDeviceInspector = (nodeId: string): void => {
    const node = runtime.graph?.nodes?.find((n) => n.id === nodeId);
    if (!(node && drawer && drawerBody)) return;
    selectedNodeId = nodeId;
    selectedEdgeId = null;
    spotlightNode(nodeId, true);

    const verdictCls =
      node.epistemic_verdict === "unverifiable"
        ? "pill-err"
        : node.epistemic_verdict === "conditional"
          ? "pill-warn"
          : "pill-ok";
    const snapEnc = enc(str(runtime.meta.snapshot));
    const devEnc = enc(node.id);
    const tierLabel = str(node.tier_label);
    const tierReason = str(node.tier_reason);

    if (drawerTitle) drawerTitle.textContent = node.label || node.id;
    if (drawerSub) {
      drawerSub.innerHTML = [
        pill(node.role || "device", "pill-accent"),
        node.platform ? pill(node.platform, "mono") : "",
        tierLabel ? pill(tierLabel) : "",
        pill(node.epistemic_verdict || "proven", verdictCls),
      ].join(" ");
    }

    const incident = (runtime.graph?.edges || []).filter(
      (e) => e.source === node.id || e.target === node.id,
    );
    const m = node.metadata || {};
    const splitList = (raw: string | undefined, sep: string): string[] =>
      (raw || "")
        .split(sep)
        .map((s) => s.trim())
        .filter(Boolean);
    const [protocols, vrfs, ifaces] = [
      splitList(m.protocols, ","),
      splitList(m.vrf_list, ","),
      splitList(m.iface_summary, "|"),
    ];

    let html = "";
    const snowflakeDiffs = asStringArray(node.snowflake_diffs);
    if (node.is_snowflake && snowflakeDiffs.length) {
      html += section(
        "❄ Structural Snowflake Deltas",
        `<pre>${escapeHtml(snowflakeDiffs.join("\n"))}</pre>`,
      );
    }
    const foldedMembers = asStringArray(node.folded_members);
    const foldedCount = num(node.folded_count, 0);
    if (node.kind === "folded_cohort" && foldedMembers.length) {
      const cohortId = m.cohort_id || node.id.replace(/^cohort:/, "");
      const extraCount = Math.max(0, foldedCount - foldedMembers.length);
      html += section(
        `Fleet Cohort (×${foldedCount})`,
        `<div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px;">` +
          foldedMembers
            .map(
              (mem) =>
                `<a class="pill mono" href="${runtime.topoHref(`coi=${enc(mem)}&coi_hops=2`)}" title="Focus Cone-of-Influence on ${escapeHtml(mem)}">${escapeHtml(mem)}</a>`,
            )
            .join("") +
          (extraCount > 0
            ? `<span class="pill muted">+${extraCount} more · press ⌘K to search</span>`
            : "") +
          `</div><a class="btn btn-sm" href="${runtime.topoHref(`fold=true&expand_cohort=${enc(cohortId)}`)}">Expand Cohort on Canvas</a>`,
      );
    }

    html += section(
      "Device Overview",
      kvGrid([
        [
          "Layer Placement",
          tierLabel ? `${tierLabel}${tierReason ? ` — ${tierReason}` : ""}` : tierReason,
        ],
        ["Site / Pod", node.site_pod || ""],
        ["Interfaces", m.interfaces || "0"],
        ["VRFs", m.vrfs || "0"],
        ["BGP Local AS", m.bgp_as ? `AS ${m.bgp_as}` : ""],
        ["Router ID", m.router_id || ""],
        ["Unknowns", node.unknown_count],
      ]) +
        (protocols.length
          ? `<div style="display:flex;flex-wrap:wrap;gap:5px;margin-top:10px;">${protocols.map((p) => pill(p, "pill-purple")).join("")}</div>`
          : "") +
        (vrfs.length
          ? `<div style="display:flex;flex-wrap:wrap;gap:5px;margin-top:8px;">${vrfs.map((v) => pill(`VRF ${v}`, "mono")).join("")}</div>`
          : ""),
    );

    html += section(
      `Peer Relationships (${incident.length})`,
      !incident.length
        ? `<p class="muted" style="margin:0;font-size:12px;">No visible edges in this semantic lens.</p>`
        : incident
            .map((e) => {
              const peer = e.source === node.id ? e.target : e.source;
              const dot =
                e.status === "down"
                  ? "dot-err"
                  : e.status === "degraded" || e.status === "blocked"
                    ? "dot-warn"
                    : "dot-ok";
              return (
                `<div class="peer-item" data-jump-node="${escapeHtml(peer)}"><div><span class="dot ${dot}" style="margin-right:6px;"></span><strong>${escapeHtml(peer)}</strong>` +
                `<div class="muted mono" style="font-size:11px;">${escapeHtml(e.label || "")}</div></div>${pill((e.protocol || "").toUpperCase(), "mono")}</div>`
              );
            })
            .join(""),
    );

    if (ifaces.length && node.kind !== "device") {
      html += section(
        "Interfaces &amp; Addressing",
        `<div class="mono" style="font-size:11.5px;display:flex;flex-direction:column;gap:4px;">` +
          ifaces
            .map(
              (line) =>
                `<div style="padding:3px 6px;border-radius:4px;background:var(--surface-2);">${escapeHtml(line)}</div>`,
            )
            .join("") +
          `</div>`,
      );
    }

    html += section(
      "Quick Actions",
      `<div style="display:flex;flex-wrap:wrap;gap:8px;">` +
        (node.kind === "device"
          ? `<button type="button" class="btn btn-sm" id="btn-expand-full-model">⊞ Expand Full Neutral Model</button><a class="btn btn-ghost btn-sm" href="/?snapshot=${snapEnc}&tab=explorer&device=${devEnc}">3-Pane Explorer</a>`
          : "") +
        `<a class="btn btn-ghost btn-sm" href="${runtime.topoHref(`coi=${devEnc}&coi_hops=1`)}">CoI 1-Hop</a>` +
        `<a class="btn btn-ghost btn-sm" href="${runtime.topoHref(`coi=${devEnc}&coi_hops=2`)}">CoI 2-Hop</a></div>`,
    );

    if (node.kind === "device") {
      html += section(
        "Structured Neutral Model",
        `<div id="drawer-neutral-model-host" class="muted" style="font-size:12px;">Loading NeutralConfig model...</div>`,
      );
    }

    drawerBody.innerHTML = html;
    drawer.classList.add("is-open");
    syncDrawerReserve();
    bindJumpNodes(drawerBody);

    if (node.kind === "device") {
      $("btn-expand-full-model")?.addEventListener("click", async () => {
        const model = await runtime.fetchDeviceModel(node.id);
        if (!(model && modals.modelModal && modals.modelModalBody)) return;
        if (modals.modelModalTitle)
          modals.modelModalTitle.textContent = `${node.label || node.id} — Full Neutral Model`;
        if (modals.modelModalSub) {
          const unusedCnt = num(getProp(model.structure_usage, "unused_count"), 0);
          const unusedLink =
            unusedCnt > 0
              ? `<a class="pill pill-warn mono" data-testid="device-unused-pill" href="/?snapshot=${snapEnc}&tab=workbench&question=unused_structures&nodes=${devEnc}" title="Inspect all ${unusedCnt} unused structures on ${escapeHtml(node.id)}">${unusedCnt} unused ↗</a>`
              : "";
          modals.modelModalSub.innerHTML = [
            pill(node.role || "device", "pill-accent"),
            node.platform ? pill(node.platform, "mono") : "",
            pill(
              `Epistemic: ${str(model.epistemic_verdict) || node.epistemic_verdict || "proven"}`,
              verdictCls,
            ),
            unusedLink,
            `<span class="secret-badge">🔒 Redacted</span>`,
          ]
            .filter(Boolean)
            .join(" ");
        }
        mountNeutralModelExplorer(runtime, modals.modelModalBody, model, "interfaces");
        modals.modelModal.classList.add("is-open");
      });

      void runtime.fetchDeviceModel(node.id).then((model) => {
        if (selectedNodeId !== node.id) return;
        const unusedCnt = num(getProp(model?.structure_usage, "unused_count"), 0);
        if (
          unusedCnt > 0 &&
          drawerSub &&
          !drawerSub.querySelector('[data-testid="device-unused-pill"]')
        ) {
          drawerSub.insertAdjacentHTML(
            "beforeend",
            ` <a class="pill pill-warn mono" data-testid="device-unused-pill" href="/?snapshot=${snapEnc}&tab=workbench&question=unused_structures&nodes=${devEnc}" title="Inspect all ${unusedCnt} unused structures on ${escapeHtml(node.id)}">${unusedCnt} unused ↗</a>`,
          );
        }
        const host = $("drawer-neutral-model-host");
        if (!host) return;
        if (!model) host.innerHTML = `<div class="nm-empty">Full model unavailable via API.</div>`;
        else mountNeutralModelExplorer(runtime, host, model, "interfaces");
      });
    }
  };

  const renderEndpointCard = (
    name: string,
    admin: string,
    iface: string,
    ip: string,
    mtu: unknown,
    vrf: string | undefined,
    acls: string | undefined,
  ): string =>
    `<div class="nm-card" style="cursor:pointer;margin:0;" data-jump-node="${escapeHtml(name)}">` +
    `<div class="nm-card-title"><strong>${escapeHtml(name)}</strong><span class="pill ${admin === "down" ? "pill-err" : "pill-ok"}" style="padding:1px 6px;font-size:10px;">${escapeHtml(admin)}</span></div>` +
    `<div class="mono muted" style="font-size:11px;">${escapeHtml(iface)}</div>` +
    `<div class="mono" style="font-size:11px;margin-top:3px;">${escapeHtml(ip)}</div>` +
    `<div class="muted mono" style="font-size:10.5px;margin-top:3px;">MTU: ${escapeHtml(mtu)}${vrf ? ` · VRF ${escapeHtml(vrf)}` : ""}</div>` +
    (acls
      ? `<div class="muted mono" style="font-size:10px;margin-top:2px;">ACLs: ${escapeHtml(acls)}</div>`
      : "") +
    `</div>`;

  const EDGE_KNOWN_KEYS = new Set([
    "source_ip",
    "target_ip",
    "local_ip",
    "remote_ip",
    "source_mtu",
    "target_mtu",
    "source_admin",
    "target_admin",
    "source_vrf",
    "target_vrf",
    "source_acls",
    "target_acls",
    "vrf",
    "local_as",
    "remote_as",
    "area",
    "network_type",
    "cost",
    "level",
    "metric",
    "stp_state",
    "access_vlan",
    "native_vlan",
    "allowed_vlans",
    "link_origin",
    "problem_reason",
  ]);

  const openEdgeInspector = (edgeId: string): void => {
    const edge = runtime.graph?.edges?.find((e) => e.id === edgeId);
    if (!(edge && drawer && drawerBody)) return;
    selectedEdgeId = edgeId;
    selectedNodeId = null;
    spotlightEdge(edgeId, true);
    raiseEdgeToOverlay(edgeId);

    const statusLower = String(edge.status || "up").toLowerCase();
    const statusMap: Record<string, [string, string]> = {
      down: ["pill-err", "is-err"],
      degraded: ["pill-warn", "is-warn"],
      blocked: ["pill-purple", "is-blocked"],
    };
    const [statusCls, bannerCls] = statusMap[statusLower] || ["pill-ok", "is-ok"];

    if (drawerTitle) drawerTitle.textContent = `${edge.source} ↔ ${edge.target}`;
    if (drawerSub)
      drawerSub.innerHTML = `${pill((edge.protocol || "").toUpperCase(), "pill-accent mono")} ${pill(edge.status || "up", statusCls)}`;

    const renderEdgeContent = (richRel: JsonObj | null): void => {
      const m = edge.metadata || {};
      const problemReason = str(richRel?.problem_reason) || m.problem_reason || m.reason || "";
      const richSrcIps = asStringArray(richRel?.source_ips);
      const richDstIps = asStringArray(richRel?.target_ips);
      const srcIp =
        (richSrcIps.length ? richSrcIps.join(", ") : null) || m.source_ip || m.local_ip || "—";
      const dstIp =
        (richDstIps.length ? richDstIps.join(", ") : null) || m.target_ip || m.remote_ip || "—";
      const bannerTitle =
        statusLower === "up"
          ? "✓ Healthy / Compatible Relationship"
          : `⚠ Unhealthy Relationship (${statusLower.toUpperCase()})`;

      let html =
        `<div class="status-banner ${bannerCls}"><strong>${escapeHtml(bannerTitle)}</strong>` +
        (problemReason
          ? `<span style="font-size:12px;">${escapeHtml(problemReason)}</span>`
          : `<span class="muted" style="font-size:11.5px;">${escapeHtml(edge.label || "")}</span>`) +
        `</div>`;

      html += section(
        "Endpoints",
        `<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">` +
          renderEndpointCard(
            edge.source,
            richRel?.source_admin_up === false ? "down" : m.source_admin || "up",
            str(richRel?.source_interface || edge.source_iface, "—"),
            srcIp,
            m.source_mtu || richRel?.mtu || "—",
            m.source_vrf,
            m.source_acls,
          ) +
          renderEndpointCard(
            edge.target,
            richRel?.target_admin_up === false ? "down" : m.target_admin || "up",
            str(richRel?.target_interface || edge.target_iface, "—"),
            dstIp,
            m.target_mtu || richRel?.mtu || "—",
            m.target_vrf,
            m.target_acls,
          ) +
          `</div>`,
      );

      const bundledItems = asRecordArray(edge.bundled_items);
      if ((edge.bundle_count || 1) > 1 && bundledItems.length) {
        const rowsHtml = bundledItems
          .map((item) => {
            const pairStr = `${str(item.source_iface, "—")} ↔ ${str(item.target_iface, "—")}`;
            return `<tr><td class="mono">${escapeHtml(pairStr)}</td><td class="mono">${escapeHtml(item.subnet_or_vlan || item.label || "—")}</td><td>${statusPill(item.status)}</td></tr>`;
          })
          .join("");
        html += section(
          `Bundled Links (×${edge.bundle_count})`,
          `<div class="table-wrap" style="max-height:240px;" data-testid="bundled-links-table">` +
            `<table data-sortable="true"><thead><tr><th>Interfaces</th><th>Subnet / VLAN</th><th>Status</th></tr></thead><tbody>${rowsHtml}</tbody></table></div>`,
        );
      }

      const richVlans = asArray(richRel?.vlans);
      const protoRows: [string, unknown][] = [
        ["Shared Subnet", richRel?.subnet],
        ["VRF", m.vrf],
        [
          "BGP ASNs",
          m.local_as || m.remote_as ? `AS ${m.local_as || "?"} ↔ AS ${m.remote_as || "?"}` : "",
        ],
        ["OSPF Area", m.area],
        ["OSPF Network Type", m.network_type],
        ["OSPF Cost", m.cost],
        ["IS-IS Level", m.level],
        ["IS-IS Metric", m.metric],
        ["STP State", m.stp_state],
        ["Access VLAN", m.access_vlan],
        ["Native VLAN", m.native_vlan],
        ["Allowed VLANs", m.allowed_vlans],
        ["VLANs", richVlans.length ? richVlans.join(", ") : ""],
        [
          "Link Discovery",
          m.link_origin === "explicit_l1"
            ? "Explicit L1 Topology"
            : m.link_origin === "inferred_l3"
              ? "Inferred L3 Subnet"
              : m.link_origin,
        ],
      ];
      const protoPairs: [string, string][] = [
        ["bgp", "BGP"],
        ["ospf", "OSPF"],
        ["isis", "IS-IS"],
        ["stp", "STP"],
        ["vxlan", "VXLAN"],
      ];
      for (const [key, prefix] of protoPairs) {
        if (isRecord(richRel?.[key])) {
          for (const [k, v] of Object.entries(richRel[key])) {
            protoRows.push([`${prefix} ${k.replace(/_/g, " ")}`, v]);
          }
        }
      }
      if (isRecord(richRel?.security)) {
        const secPairs: [string, string][] = [
          ["ingress_acls", "Ingress ACLs"],
          ["egress_acls", "Egress ACLs"],
          ["nat_rules", "NAT Rules"],
          ["zone_policies", "Zone Policies"],
        ];
        for (const [k, lbl] of secPairs) {
          const arrVal = asStringArray(richRel.security[k]);
          if (arrVal.length) protoRows.push([lbl, arrVal.join(", ")]);
        }
      }
      for (const [k, v] of Object.entries(m)) {
        if (!EDGE_KNOWN_KEYS.has(k)) protoRows.push([k.replace(/_/g, " "), v]);
      }

      html +=
        section("Protocol & Link Attributes", kvGrid(protoRows)) +
        section(
          "Flow Diagnostics",
          `<button type="button" class="btn btn-sm" id="btn-trace-across-link">⚡ Trace Flow Across Link</button>`,
        );

      drawerBody.innerHTML = html;
      drawer.classList.add("is-open");
      syncDrawerReserve();
      bindJumpNodes(drawerBody);

      const cleanIp = (raw: string): string =>
        (String(raw).split(",")[0] || "").split("/")[0]?.trim() || "";
      const traceSrcIp = cleanIp(srcIp);
      const traceDstIp = cleanIp(dstIp);
      $("btn-trace-across-link")?.addEventListener("click", () => {
        const form = $("studio-trace-form");
        if (!(form instanceof HTMLFormElement)) return;
        const setVal = (name: string, val: string): void => {
          const el = form.querySelector(`[name="${name}"]`);
          if (
            (el instanceof HTMLInputElement || el instanceof HTMLSelectElement) &&
            val &&
            val !== "—"
          ) {
            el.value = val;
          }
        };
        setVal("trace_src_node", edge.source);
        setVal("trace_src_ip", traceSrcIp);
        setVal("trace_dst_ip", traceDstIp);
        form.scrollIntoView({ behavior: "smooth", block: "center" });
        if (traceSrcIp && traceDstIp && traceSrcIp !== "—" && traceDstIp !== "—")
          form.requestSubmit();
      });
    };

    renderEdgeContent(null);
    void runtime.fetchRelationships(edge.source).then((rels) => {
      if (selectedEdgeId !== edgeId || !rels.length) return;
      const edgeProto = (edge.protocol || "").toLowerCase();
      const match = rels.find(
        (r) =>
          r.id === edge.id ||
          (((r.source === edge.source && r.target === edge.target) ||
            (r.source === edge.target && r.target === edge.source)) &&
            (!r.kind || str(r.kind).toLowerCase() === edgeProto)),
      );
      if (match) renderEdgeContent(match);
    });
  };

  if (stage && svg && runtime.graph) {
    let panning = false;
    let startX = 0;
    let startY = 0;
    let startTx = 0;
    let startTy = 0;
    let gestureStartScale = 1;

    // Mac trackpad gestures: plain two-finger scroll PANS; ctrlKey pinch ZOOMS
    stage.addEventListener(
      "wheel",
      (ev) => {
        if (!isSvgActive()) return;
        ev.preventDefault();
        const rect = stage.getBoundingClientRect();
        const vb = svg.viewBox.baseVal;
        if (ev.ctrlKey) {
          const cx = ((ev.clientX - rect.left) / (rect.width || 1)) * (vb.width || rect.width || 1);
          const cy =
            ((ev.clientY - rect.top) / (rect.height || 1)) * (vb.height || rect.height || 1);
          zoomAt(Math.exp(-ev.deltaY * 0.012), cx, cy);
        } else if (!ev.metaKey) {
          const dx = (ev.deltaX / (rect.width || 1)) * (vb.width || rect.width || 1);
          const dy = (ev.deltaY / (rect.height || 1)) * (vb.height || rect.height || 1);
          tx -= dx;
          ty -= dy;
          updateTransform();
        }
      },
      { passive: false },
    );

    // Safari trackpad pinch gesture events
    stage.addEventListener("gesturestart", (ev) => {
      if (!isSvgActive()) return;
      ev.preventDefault();
      gestureStartScale = scale;
    });
    stage.addEventListener("gesturechange", (ev) => {
      if (!isSvgActive()) return;
      ev.preventDefault();
      const vb = svg.viewBox.baseVal;
      const evScale = "scale" in ev && typeof ev.scale === "number" ? ev.scale : 1;
      const targetScale = Math.min(3.5, Math.max(0.12, gestureStartScale * evScale));
      zoomAt(targetScale / scale, vb.width / 2, vb.height / 2);
    });

    // Swimlane ⓘ info badge click -> explain lane classification rule in inspector
    $$(".viz-tier-info", svg).forEach((infoEl) => {
      infoEl.addEventListener("click", (ev) => {
        ev.stopPropagation();
        const label = infoEl.getAttribute("data-tier-label") || "Layer";
        const desc = infoEl.getAttribute("data-tier-info") || "";
        if (drawerTitle) drawerTitle.textContent = `Layer: ${label}`;
        if (drawerSub) drawerSub.innerHTML = pill("Classification Rule", "pill-accent");
        if (drawerBody)
          drawerBody.innerHTML = section(
            "How devices are placed in this lane",
            `<p style="margin:0;font-size:13px;line-height:1.5;">${escapeHtml(desc)}</p>`,
          );
        drawer?.classList.add("is-open");
      });
    });
    // Auto-fit wide graphs cleanly on initial mount with readable default zoom floor
    fitCanvas(true);

    stage.addEventListener("pointerdown", (ev) => {
      if (!isSvgActive()) return;
      if (
        ev.target instanceof Element &&
        ev.target.closest(".viz-node, .viz-edge, .canvas-toolbar")
      )
        return;
      panning = true;
      stage.classList.add("is-panning");
      startX = ev.clientX;
      startY = ev.clientY;
      startTx = tx;
      startTy = ty;
    });
    window.addEventListener("pointermove", (ev) => {
      if (!panning) return;
      const rect = stage.getBoundingClientRect();
      const vb = svg.viewBox.baseVal;
      tx = startTx + ((ev.clientX - startX) / rect.width) * vb.width;
      ty = startTy + ((ev.clientY - startY) / rect.height) * vb.height;
      updateTransform();
    });
    window.addEventListener("pointerup", () => {
      panning = false;
      stage.classList.remove("is-panning");
    });

    $$(".viz-node", svg).forEach((nEl) => {
      const id = nEl.getAttribute("data-node-id");
      nEl.addEventListener("mouseenter", () => {
        if (!(selectedNodeId || selectedEdgeId) && id) spotlightNode(id, false);
      });
      nEl.addEventListener("mouseleave", () => {
        if (!(selectedNodeId || selectedEdgeId)) clearSpotlight();
      });
      nEl.addEventListener("click", (ev) => {
        ev.stopPropagation();
        if (!id) return;
        const mev = ev as MouseEvent;
        if (mev.altKey && window.__hcStudio?.handleAltSeverNode) {
          window.__hcStudio.handleAltSeverNode(id);
          return;
        }
        if (mev.shiftKey && window.__hcStudio?.handleShiftPickNode) {
          window.__hcStudio.handleShiftPickNode(id);
          return;
        }
        openDeviceInspector(id);
      });
      nEl.addEventListener("keydown", (ev) => {
        const kev = ev as KeyboardEvent;
        if (kev.key === "Enter" && id) openDeviceInspector(id);
      });
    });

    $$(".viz-edge", svg).forEach((eEl) => {
      const id = eEl.getAttribute("data-edge-id");
      eEl.addEventListener("mouseenter", () => {
        if (id) raiseEdgeToOverlay(id);
        if (!(selectedNodeId || selectedEdgeId) && id) spotlightEdge(id, false);
      });
      eEl.addEventListener("mouseleave", () => {
        if (selectedEdgeId) raiseEdgeToOverlay(selectedEdgeId);
        else clearHoverOverlay();
        if (!(selectedNodeId || selectedEdgeId)) clearSpotlight();
      });
      eEl.addEventListener("click", (ev) => {
        ev.stopPropagation();
        if (!id) return;
        const mev = ev as MouseEvent;
        if (mev.altKey && window.__hcStudio?.handleAltSeverEdge) {
          const edgeObj = runtime.graph?.edges?.find((x) => x.id === id);
          window.__hcStudio.handleAltSeverEdge(
            edgeObj ? `${edgeObj.source}↔${edgeObj.target}` : id,
          );
          return;
        }
        openEdgeInspector(id);
      });
    });

    svg.addEventListener("click", (ev) => {
      if (!(ev.target instanceof Element && ev.target.closest(".viz-node, .viz-edge")))
        closeDrawer();
    });

    const zoomCenter = (factor: number) => () => {
      if (!isSvgActive()) return;
      const vb = svg.viewBox.baseVal;
      const w = vb?.width || stage.getBoundingClientRect().width || 800;
      const h = vb?.height || stage.getBoundingClientRect().height || 560;
      zoomAt(factor, w / 2, h / 2);
    };
    onClick("viz-zoom-in", zoomCenter(1.22));
    onClick("viz-zoom-out", zoomCenter(0.82));
    onClick("viz-fit", () => {
      if (isSvgActive()) fitCanvas(false);
    });
    onClick("viz-reset", () => {
      if (!isSvgActive()) return;
      fitCanvas(false);
      closeDrawer();
    });
  }

  return {
    stage,
    svg,
    drawer,
    openDeviceInspector,
    openEdgeInspector,
    closeDrawer,
    focusNode,
    fitCanvas,
    bindJumpNodes,
    syncDrawerReserve,
    applySvgDensity,
    applySvgLabels,
    syncSvgZoomReadout,
    getSelectedNodeId: () => selectedNodeId,
    getSelectedEdgeId: () => selectedEdgeId,
  };
}
