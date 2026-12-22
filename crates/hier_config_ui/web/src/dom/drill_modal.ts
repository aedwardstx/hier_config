import { mountNeutralModelExplorer } from "./explorer";
import {
  chipsCard,
  collectBgpNeighborPolicies,
  collectInterfacePolicies,
  collectInterfaceZones,
  collectLagMembers,
  collectNacInterfaces,
  collectStructureCallers,
  collectVlanInterfaces,
  drillChip,
  formatQosActions,
  formatQosClause,
  formatTrackKind,
  getAuthoritativeRefs,
  getNacPolicy,
  isStructureUnused,
  kvEntriesFrom,
  nacModeSummaryLabel,
  rawJsonToggle,
  renderInterfaceNacPolicyCard,
  renderKvCard,
  renderStructuredValue,
  renderTable,
  renderVlanAssociatedInterfacesHtml,
} from "./neutral_helpers";
import {
  $,
  $$,
  asArray,
  asRecord,
  asRecordArray,
  asRecordOrNull,
  asStringArray,
  bindModal,
  type DrillEntry,
  enc,
  escapeHtml,
  formatRedacted,
  getProp,
  getRec,
  type InspectorController,
  isRecord,
  type JsonObj,
  type ModalController,
  objEntries,
  objKeys,
  objValues,
  pill,
  type StudioRuntime,
  str,
  type UsageIndex,
} from "./types";

export function initModalsAndDrillDown(
  runtime: StudioRuntime,
  getInspector: () => InspectorController,
): ModalController {
  const modelModal = $("studio-model-modal");
  const modelModalTitle = $("model-modal-title");
  const modelModalSub = $("model-modal-sub");
  const modelModalBody = $("model-modal-body");
  const closeModelModal = bindModal(modelModal, "model-modal-close");

  // Unified Click-to-Dive-Deeper Drill-Down Modal with Breadcrumb History
  const drillModal = $("studio-drill-modal");
  const drillCrumbs = $("drill-breadcrumbs");
  const drillTitle = $("drill-title");
  const drillSub = $("drill-sub");
  const drillBack = $("drill-back");
  const drillBody = $("drill-body");
  let drillHistory: DrillEntry[] = [];
  const closeDrillModal = bindModal(drillModal, "drill-close", () => {
    drillHistory = [];
    drillModal?.classList.remove("is-open");
  });

  const resolveDeviceModel = async (deviceName?: string): Promise<JsonObj | null> => {
    const target =
      deviceName ||
      str(runtime.initialDeviceModel?.device) ||
      getInspector().getSelectedNodeId() ||
      "";
    if (!target) return runtime.initialDeviceModel || null;
    if (runtime.initialDeviceModel && str(runtime.initialDeviceModel.device) === target)
      return runtime.initialDeviceModel;
    return await runtime.fetchDeviceModel(target);
  };

  const lookupPolicyDefinition = (
    neutral: JsonObj | null | undefined,
    kind: string,
    name: string,
  ): { def: JsonObj | null; kindLabel: string } => {
    const pol = getRec(neutral, "policy");
    const sec = getRec(neutral, "security");
    const ov = getRec(neutral, "overlays");
    const svc = getRec(neutral, "services");
    const netObjGroups = asRecord(sec.network_object_groups);
    const mapByKind: Record<string, [JsonObj, string]> = {
      route_policy: [asRecord(pol.route_policies), "Route Policy"],
      prefix_list: [asRecord(pol.prefix_lists), "Prefix List"],
      community_list: [asRecord(pol.community_lists), "Community List"],
      as_path_list: [asRecord(pol.as_path_lists), "AS-Path List"],
      route_condition: [asRecord(pol.route_conditions), "Route Condition"],
      ipv4_acl: [asRecord(sec.ipv4_acls), "IPv4 ACL"],
      ipv6_acl: [asRecord(sec.ipv6_acls), "IPv6 ACL"],
      pbr_policy: [asRecord(ov.pbr_policies || pol.route_policies), "PBR Policy"],
      qos_policy: [asRecord(svc.qos_class_maps || svc.qos_policy_maps), "QoS Policy"],
      object_group: [
        netObjGroups[name] ? netObjGroups : asRecord(sec.service_object_groups),
        "Object Group",
      ],
    };
    const pair = mapByKind[kind];
    if (pair?.[0]?.[name]) {
      return { def: asRecord(pair[0][name]), kindLabel: pair[1] };
    }
    // Fallback cross-search across policy/security buckets
    const fallbacks: [JsonObj, string][] = [
      [asRecord(pol.route_policies), "Route Policy"],
      [asRecord(pol.prefix_lists), "Prefix List"],
      [asRecord(sec.ipv4_acls), "IPv4 ACL"],
      [asRecord(sec.ipv6_acls), "IPv6 ACL"],
      [asRecord(pol.community_lists), "Community List"],
      [asRecord(pol.as_path_lists), "AS-Path List"],
      [asRecord(ov.pbr_policies), "PBR Policy"],
      [asRecord(svc.qos_class_maps), "QoS Class-Map"],
    ];
    for (const [bucket, lbl] of fallbacks) {
      if (bucket[name]) return { def: asRecord(bucket[name]), kindLabel: lbl };
    }
    return { def: null, kindLabel: pair ? pair[1] : kind.replace(/_/g, " ") };
  };

  const renderPolicyStatementsHtml = (def: JsonObj, kind: string, dev: string): string => {
    const rows =
      def.statements || def.lines || def.entries || def.clauses || def.terms || def.rules;
    let html = "";
    const metaEntries = Object.entries(def).filter(
      ([k, v]) =>
        !["statements", "lines", "entries", "clauses", "terms", "rules", "name"].includes(k) &&
        v !== null &&
        v !== undefined &&
        v !== "",
    );
    if (metaEntries.length)
      html += renderKvCard(
        "Definition Metadata",
        metaEntries.map(([k, v]) => [k.replace(/_/g, " "), v]),
        "",
        dev,
      );
    const rowRecords = asRecordArray(rows);
    if (rowRecords.length) {
      html +=
        `<div class="nm-card"><div class="nm-card-title"><span>Rules / Statements</span><span class="pill pill-accent mono">${rowRecords.length}</span></div>` +
        `<div class="sv-list">` +
        rowRecords
          .map((st, idx) => {
            const seq = st.sequence ?? st.seq ?? st.line_number ?? idx + 1;
            const action = String(st.action || st.disposition || "").toLowerCase();
            const actCls =
              action.includes("permit") || action.includes("accept")
                ? "pill-ok"
                : action.includes("deny") || action.includes("drop") || action.includes("reject")
                  ? "pill-err"
                  : "pill-accent";
            const headBadges = [
              `<span class="pill mono">#${escapeHtml(seq)}</span>`,
              action
                ? `<span class="pill ${actCls}">${escapeHtml(action.toUpperCase())}</span>`
                : "",
              st.name ? `<span class="mono"><strong>${escapeHtml(st.name)}</strong></span>` : "",
              st.remark ? `<span class="muted">! ${escapeHtml(st.remark)}</span>` : "",
            ]
              .filter(Boolean)
              .join("");
            const rest = Object.entries(st).filter(
              ([k, v]) =>
                ![
                  "sequence",
                  "seq",
                  "line_number",
                  "action",
                  "disposition",
                  "name",
                  "remark",
                  "source_line",
                ].includes(k) &&
                v !== null &&
                v !== undefined &&
                v !== "" &&
                !(Array.isArray(v) && !v.length),
            );
            return (
              `<div class="sv-item"><div class="sv-item-head">${headBadges}</div>` +
              (rest.length
                ? `<div class="sv-kv">${rest.map(([k, v]) => `<span class="kv-key">${escapeHtml(k.replace(/_/g, " "))}</span><span class="kv-val">${renderStructuredValue(v, { key: k, device: dev })}</span>`).join("")}</div>`
                : "") +
              (st.source_line
                ? `<div class="sv-source-line mono">${formatRedacted(st.source_line)}</div>`
                : "") +
              `</div>`
            );
          })
          .join("") +
        `</div></div>`;
    } else if (!metaEntries.length) {
      html += renderStructuredValue(def, { device: dev });
    }
    return html + rawJsonToggle(kind, def, 240, 10);
  };

  const renderDrillContent = async (entry: DrillEntry): Promise<void> => {
    if (!(drillBody && drillTitle && drillSub)) return;
    const { kind, name, extra } = entry;
    const dev =
      entry.device ||
      str(runtime.initialDeviceModel?.device) ||
      getInspector().getSelectedNodeId() ||
      "";
    if (drillCrumbs) {
      drillCrumbs.innerHTML = drillHistory
        .map(
          (h, i) =>
            (i > 0 ? "<span>›</span>" : "") +
            (i === drillHistory.length - 1
              ? `<span class="mono" style="color:var(--text);font-weight:600;">${escapeHtml(h.label || h.name)}</span>`
              : `<button type="button" class="drill-crumb mono" data-crumb-idx="${i}">${escapeHtml(h.label || h.name)}</button>`),
        )
        .join("");
      $$("[data-crumb-idx]", drillCrumbs).forEach((b) => {
        b.addEventListener("click", () => {
          const idx = Number(b.getAttribute("data-crumb-idx"));
          if (!Number.isNaN(idx) && idx < drillHistory.length) {
            drillHistory = drillHistory.slice(0, idx + 1);
            const last = drillHistory[drillHistory.length - 1];
            if (last) void renderDrillContent(last);
          }
        });
      });
    }
    if (drillBack) drillBack.style.display = drillHistory.length > 1 ? "" : "none";

    if (kind === "device") {
      if (runtime.graph?.nodes?.some((n) => n.id === name)) {
        closeDrillModal();
        getInspector().focusNode(name);
        getInspector().openDeviceInspector(name);
        return;
      }
      const model = await runtime.fetchDeviceModel(name);
      if (model && modelModal && modelModalBody) {
        closeDrillModal();
        if (modelModalTitle) modelModalTitle.textContent = `${name} — Full Neutral Model`;
        if (modelModalSub)
          modelModalSub.innerHTML = pill(
            `Epistemic: ${str(model.epistemic_verdict, "proven")}`,
            "pill-accent",
          );
        mountNeutralModelExplorer(runtime, modelModalBody, model, "interfaces");
        modelModal.classList.add("is-open");
        return;
      }
      window.location.href = `/?snapshot=${enc(str(runtime.meta.snapshot))}&tab=explorer&device=${enc(name)}`;
      return;
    }

    drillTitle.textContent = name;
    drillSub.innerHTML = `${pill(kind.replace(/_/g, " "), "pill-accent")}${dev ? ` ${drillChip("device", dev, dev, "", dev)}` : ""}`;
    drillBody.innerHTML = '<div class="muted" style="font-size:12px;">Loading detail...</div>';
    drillModal?.classList.add("is-open");

    const model = await resolveDeviceModel(dev);
    const neutral = getRec(model, "neutral");
    const activeDev = str(model?.device) || dev;

    if (
      [
        "route_policy",
        "prefix_list",
        "community_list",
        "as_path_list",
        "route_condition",
        "ipv4_acl",
        "ipv6_acl",
        "object_group",
      ].includes(kind)
    ) {
      const { def, kindLabel } = lookupPolicyDefinition(neutral, kind, name);
      const usage = asRecordOrNull(model?.structure_usage) as UsageIndex | null;
      const callers = collectStructureCallers(neutral, kind, name, activeDev);
      const authRefs = getAuthoritativeRefs(usage, kind, name);
      const isUnused = usage
        ? isStructureUnused(usage, kind, name)
        : callers.length === 0 && authRefs.length === 0;
      const totalRefs = Math.max(callers.length, authRefs.length);
      const usagePill = def
        ? isUnused
          ? pill("Unused", "pill-warn")
          : pill(`Used by ${totalRefs}`, "pill-ok")
        : "";
      const refChips = callers.length
        ? callers
        : authRefs.map((ctx) => `<span class="pill mono">${escapeHtml(ctx)}</span>`);
      drillSub.innerHTML = `${pill(kindLabel, "pill-accent")} ${usagePill} ${activeDev ? drillChip("device", activeDev, activeDev, "", activeDev) : ""}`;
      if (!def) {
        drillBody.innerHTML =
          `<div class="nm-card"><div class="nm-card-title"><span>Reference Not Defined</span><span class="pill policy-undef">⚠ Undefined reference</span></div>` +
          `<p class="muted" style="margin:0;font-size:12.5px;">Referenced ${escapeHtml(kindLabel)} <strong class="mono">${escapeHtml(name)}</strong> was not found in <span class="mono">${escapeHtml(activeDev || "this device")}</span>'s NeutralConfig model.</p></div>` +
          chipsCard("Referenced By", refChips);
      } else {
        drillBody.innerHTML =
          renderPolicyStatementsHtml(def, kind, activeDev) +
          (!isUnused && refChips.length
            ? chipsCard(`Referenced By (${refChips.length})`, refChips)
            : `<div class="nm-card"><div class="nm-card-title"><span>Usage</span><span class="pill pill-warn">Unused</span></div><p class="muted" style="margin:0;font-size:12px;">Not referenced by any interface, route policy, BGP/IGP process, zone policy, or management rule on <span class="mono">${escapeHtml(activeDev || "this device")}</span>.</p></div>`);
      }
      return;
    }

    if (kind === "pbr_policy") {
      const def = asRecordOrNull(
        getRec(getRec(neutral, "overlays"), "pbr_policies")[name] ||
          getRec(getRec(neutral, "policy"), "route_policies")[name],
      );
      drillTitle.textContent = `PBR Policy ${name}`;
      drillSub.innerHTML = `${pill("PBR Policy", "pill-ok")} ${activeDev ? drillChip("device", activeDev, activeDev, "", activeDev) : ""}`;
      if (!def) {
        drillBody.innerHTML = `<div class="nm-card"><div class="nm-card-title"><span>Reference Not Defined</span><span class="pill policy-undef">⚠ Undefined reference</span></div><p class="muted" style="margin:0;font-size:12.5px;">PBR policy <strong class="mono">${escapeHtml(name)}</strong> not found.</p></div>`;
        return;
      }
      const v6AclSet = new Set(objKeys(getRec(neutral, "security").ipv6_acls));
      const entries = asRecordArray(def.entries);
      const tbl = entries.length
        ? `<div class="nm-card"><div class="nm-card-title"><span>PBR Rules</span><span class="pill pill-accent mono">${entries.length}</span></div>` +
          renderTable(
            ["Seq / Term", "Matchers", "Next-Hops / Interface", "VRF", "Action"],
            entries
              .map((e, i) => {
                const seqLabel = [e.sequence ?? i + 1, e.name]
                  .filter((v) => v !== undefined && v !== null && v !== "")
                  .join(" · ");
                const aclList = [
                  ...new Set([str(e.match_acl), ...asStringArray(e.match_acls)].filter(Boolean)),
                ];
                const matchParts = [
                  ...aclList.map((a) =>
                    drillChip(
                      v6AclSet.has(a) ? "ipv6_acl" : "ipv4_acl",
                      a,
                      a,
                      "policy-chip-in",
                      activeDev,
                    ),
                  ),
                  ...asStringArray(e.match_prefix_lists).map((pl) =>
                    drillChip("prefix_list", pl, `pl:${pl}`, "policy-chip-route", activeDev),
                  ),
                  ...asStringArray(e.src_prefixes).map(
                    (p) => `<span class="pill mono">src:${escapeHtml(p)}</span>`,
                  ),
                  ...asStringArray(e.dst_prefixes).map(
                    (p) => `<span class="pill mono">dst:${escapeHtml(p)}</span>`,
                  ),
                  e.protocol
                    ? `<span class="pill mono">proto:${escapeHtml(e.protocol)}</span>`
                    : "",
                  ...asArray(e.dst_ports).map(
                    (p) =>
                      `<span class="pill mono">dport:${escapeHtml(isRecord(p) ? `${str(p.start)}-${str(p.end)}` : p)}</span>`,
                  ),
                  ...asArray(e.dscps).map(
                    (d) => `<span class="pill mono">dscp:${escapeHtml(d)}</span>`,
                  ),
                  e.packet_length_min !== null && e.packet_length_min !== undefined
                    ? `<span class="pill mono">len:${escapeHtml(`${str(e.packet_length_min)}..${str(e.packet_length_max ?? 65535)}`)}</span>`
                    : e.packet_length_max !== null && e.packet_length_max !== undefined
                      ? `<span class="pill mono">len:${escapeHtml(`0..${str(e.packet_length_max)}`)}</span>`
                      : "",
                ].filter(Boolean);
                const nhRaw = asRecordArray(e.next_hops);
                const nhList: JsonObj[] = nhRaw.length
                  ? nhRaw
                  : e.set_next_hop
                    ? [{ address: e.set_next_hop }]
                    : [];
                const setIf = str(e.set_interface);
                const setVrf = str(e.set_next_vrf);
                const targetParts = [
                  ...nhList.map(
                    (nh) =>
                      `<span class="pill mono">${escapeHtml(`${str(nh.address)}${nh.track_id !== null && nh.track_id !== undefined ? ` (track ${str(nh.track_id)})` : ""}${nh.vrf ? `@${str(nh.vrf)}` : ""}`)}</span>`,
                  ),
                  setIf ? drillChip("interface", setIf, setIf, "", activeDev) : "",
                ].filter(Boolean);
                const actPill = e.bypass
                  ? pill("BYPASS", "pill-warn")
                  : e.drop
                    ? pill("DROP", "pill-err")
                    : e.default_next_hop
                      ? pill("DEFAULT-NH", "pill-accent")
                      : pill("FORWARD", "pill-ok");
                return (
                  `<tr><td class="mono">${escapeHtml(seqLabel)}</td>` +
                  `<td><div class="sv-chips">${matchParts.join("") || '<span class="muted">any</span>'}</div></td>` +
                  `<td><div class="sv-chips">${targetParts.join("") || '<span class="muted">—</span>'}</div></td>` +
                  `<td>${setVrf ? drillChip("vrf", setVrf, setVrf, "", activeDev) : '<span class="muted">—</span>'}</td>` +
                  `<td>${actPill}</td></tr>`
                );
              })
              .join(""),
            280,
          ) +
          `</div>`
        : renderPolicyStatementsHtml(def, kind, activeDev);
      const pbrIfaces = objEntries(neutral.interfaces)
        .filter(([, i]) => {
          const sec = getRec(i, "security");
          const l3 = getRec(i, "l3");
          return sec.pbr_policy === name || sec.ipv6_pbr_policy === name || l3.pbr_policy === name;
        })
        .map(([n, i]) =>
          drillChip(
            "interface",
            n,
            getRec(i, "security").ipv6_pbr_policy === name ? `${n} (v6)` : n,
            "",
            activeDev,
          ),
        );
      drillBody.innerHTML =
        tbl +
        chipsCard("Applied On Interfaces", pbrIfaces) +
        rawJsonToggle("pbr_policy", def, 220, 10);
      return;
    }

    if (kind === "lb_pool") {
      const pool = asRecordOrNull(getRec(getRec(neutral, "services"), "lb_pools")[name]);
      drillTitle.textContent = `LB Pool ${name}`;
      drillSub.innerHTML = `${pill("Load Balancer Pool", "pill-ok")} ${pool?.algorithm ? pill(pool.algorithm, "mono") : ""} ${activeDev ? drillChip("device", activeDev, activeDev, "", activeDev) : ""}`;
      if (!pool) {
        drillBody.innerHTML = `<div class="nm-empty">LB Pool <span class="mono">${escapeHtml(name)}</span> not defined.</div>`;
        return;
      }
      const members = asRecordArray(pool.members);
      const memTbl = members.length
        ? `<div class="nm-card"><div class="nm-card-title"><span>Backend Members</span><span class="pill pill-accent mono">${members.length}</span></div>` +
          renderTable(
            ["Address", "Port", "Weight", "Track", "State"],
            members
              .map(
                (m) =>
                  `<tr><td class="mono"><strong>${escapeHtml(m.address || "—")}</strong></td><td class="mono">${escapeHtml(m.port ?? "—")}</td>` +
                  `<td class="mono">${escapeHtml(m.weight ?? 1)}</td>` +
                  `<td>${m.track_id !== undefined && m.track_id !== null ? drillChip("track_object", String(m.track_id), `Track ${str(m.track_id)}`, "", activeDev) : '<span class="muted">—</span>'}</td>` +
                  `<td>${m.enabled === false ? pill("disabled", "pill-err") : pill("enabled", "pill-ok")}</td></tr>`,
              )
              .join(""),
            260,
          ) +
          `</div>`
        : "";
      const refVips = objEntries(getRec(neutral, "services").virtual_servers)
        .filter(([, vs]) => getProp(vs, "pool_name") === name)
        .map(([vn]) => drillChip("virtual_server", vn, vn, "", activeDev));
      drillBody.innerHTML =
        renderKvCard(
          "Pool Configuration",
          [
            ["Algorithm", pool.algorithm || "—"],
            ["Health Monitor", pool.health_monitor || "—"],
          ],
          "",
          activeDev,
        ) +
        memTbl +
        chipsCard("Referencing Virtual Servers", refVips) +
        rawJsonToggle("lb_pool", pool, 220, 10);
      return;
    }

    if (kind === "nat_pool") {
      const np = asRecordOrNull(getRec(getRec(neutral, "security"), "nat_pools")[name]);
      drillTitle.textContent = `NAT Pool ${name}`;
      drillSub.innerHTML = `${pill("NAT Pool", "pill-ok")} ${activeDev ? drillChip("device", activeDev, activeDev, "", activeDev) : ""}`;
      if (!np) {
        drillBody.innerHTML = `<div class="nm-empty">NAT Pool <span class="mono">${escapeHtml(name)}</span> not defined.</div>`;
        return;
      }
      const refs = asRecordArray(getRec(neutral, "security").nat_rules).filter(
        (r) => r.pool_name === name,
      );
      drillBody.innerHTML =
        renderKvCard("NAT Pool Range", kvEntriesFrom(np, new Set(["name"])), "", activeDev) +
        (refs.length
          ? renderKvCard(`Referencing NAT Rules (${refs.length})`, [["rules", refs]], "", activeDev)
          : "") +
        rawJsonToggle("nat_pool", np, 220, 10);
      return;
    }

    if (kind === "app_group") {
      const ag = asRecordOrNull(getRec(getRec(neutral, "security"), "application_groups")[name]);
      drillTitle.textContent = `Application Group ${name}`;
      drillSub.innerHTML = `${pill("Application Group", "pill-purple")} ${activeDev ? drillChip("device", activeDev, activeDev, "", activeDev) : ""}`;
      if (!ag) {
        drillBody.innerHTML = `<div class="nm-empty">Application Group <span class="mono">${escapeHtml(name)}</span> not defined.</div>`;
        return;
      }
      const refPols = asRecordArray(getRec(neutral, "security").zone_policies)
        .filter((zp) => asStringArray(zp.applications).includes(name))
        .map(
          (zp, i) => `<span class="pill mono">${escapeHtml(zp.name || `Policy #${i + 1}`)}</span>`,
        );
      drillBody.innerHTML =
        renderKvCard("Members", [["members", ag.members || []]], "", activeDev) +
        chipsCard("Referencing Zone Policies", refPols, "pill-warn") +
        rawJsonToggle("app_group", ag, 220, 10);
      return;
    }

    if (kind === "bfd_profile") {
      const prof = asRecordOrNull(getRec(getRec(neutral, "routing"), "bfd_profiles")[name]);
      drillTitle.textContent = `BFD Profile ${name}`;
      drillSub.innerHTML = `${pill("BFD Profile", "pill-accent")} ${prof?.authentication_key ? '<span class="secret-badge">🔒 REDACTED</span>' : ""} ${activeDev ? drillChip("device", activeDev, activeDev, "", activeDev) : ""}`;
      if (!prof) {
        drillBody.innerHTML = `<div class="nm-empty">BFD Profile <span class="mono">${escapeHtml(name)}</span> not defined.</div>`;
        return;
      }
      const t = getRec(prof, "timers");
      const bfdUsers: string[] = [];
      for (const [iname, iface] of objEntries(neutral.interfaces)) {
        if (
          getRec(iface, "l3").bfd_profile === name ||
          getRec(iface, "services").bfd_profile === name
        ) {
          bfdUsers.push(drillChip("interface", iname, iname, "", activeDev));
        }
      }
      asRecordArray(getRec(neutral, "routing").bgp_processes).forEach((proc, pIdx) => {
        for (const [pgName, pg] of objEntries(proc.peer_groups)) {
          if (getProp(pg, "bfd_profile") === name)
            bfdUsers.push(
              drillChip(
                "bgp_peer_group",
                pgName,
                `peer-group ${pgName}`,
                "",
                activeDev,
                String(pIdx),
              ),
            );
        }
        const nbrs = Array.isArray(proc.neighbors)
          ? asRecordArray(proc.neighbors)
          : objValues(proc.neighbors).filter(isRecord);
        nbrs.forEach((n, nIdx) => {
          const ip = str(n.peer_ip || n.ip || n.address);
          if (ip && n.bfd_profile === name)
            bfdUsers.push(
              drillChip("bgp_neighbor", ip, `BGP ${ip}`, "", activeDev, `${pIdx}:${nIdx}`),
            );
        });
      });
      drillBody.innerHTML =
        renderKvCard(
          "BFD Timers & Auth",
          [
            ["Desired Min TX (ms)", t.desired_min_tx_ms ?? "—"],
            ["Required Min RX (ms)", t.required_min_rx_ms ?? "—"],
            ["Detect Multiplier", t.detect_multiplier ?? "—"],
            ["Echo Mode", t.echo_mode],
            ["Authentication", prof.authentication_key ? "<REDACTED>" : ""],
          ],
          "",
          activeDev,
        ) +
        chipsCard("Used By", bfdUsers) +
        rawJsonToggle(
          "bfd_profile",
          { ...prof, authentication_key: prof.authentication_key ? "<REDACTED>" : undefined },
          220,
          10,
        );
      return;
    }

    if (kind === "track_object") {
      const trackMap = getRec(getRec(neutral, "routing"), "track_objects");
      const obj = asRecordOrNull(
        trackMap[name] ||
          Object.values(trackMap).find((t) => String(getProp(t, "id")) === String(name)),
      );
      drillTitle.textContent = `Track Object #${name}`;
      drillSub.innerHTML = `${pill("Track Object", "pill-accent")} ${activeDev ? drillChip("device", activeDev, activeDev, "", activeDev) : ""}`;
      if (!obj) {
        drillBody.innerHTML = `<div class="nm-empty">Track Object <span class="mono">${escapeHtml(name)}</span> not defined.</div>`;
        return;
      }
      const trackedBy: string[] = [];
      asRecordArray(getRec(neutral, "routing").static_routes).forEach((sr) => {
        if (String(sr.track_id ?? "") === String(name)) {
          trackedBy.push(`<span class="pill mono">static ${escapeHtml(sr.prefix || "")}</span>`);
        }
      });
      for (const [iname, iface] of objEntries(neutral.interfaces)) {
        const fhrp = asRecordArray(
          getRec(iface, "l3").fhrp_groups || getProp(iface, "fhrp_groups"),
        );
        if (
          fhrp.some(
            (g) =>
              String(g.track_id ?? "") === String(name) ||
              asArray(g.tracked_objects).some(
                (to) => String(getProp(to, "track_id") ?? to) === String(name),
              ),
          )
        ) {
          trackedBy.push(drillChip("interface", iname, `FHRP ${iname}`, "", activeDev));
        }
      }
      for (const [pn, pool] of objEntries(getRec(neutral, "services").lb_pools)) {
        if (
          asRecordArray(getProp(pool, "members")).some(
            (m) => String(m.track_id ?? "") === String(name),
          )
        ) {
          trackedBy.push(drillChip("lb_pool", pn, `LB Pool ${pn}`, "", activeDev));
        }
      }
      drillBody.innerHTML =
        `<div class="nm-card"><div class="nm-card-title"><span>Target</span>${obj.default_up === false ? pill("default down", "pill-err") : pill("default up", "pill-ok")}</div>${formatTrackKind(obj.kind, activeDev)}</div>` +
        renderKvCard("Track Attributes", kvEntriesFrom(obj), "", activeDev) +
        chipsCard("Tracked By", trackedBy) +
        rawJsonToggle("track_object", obj, 220, 10);
      return;
    }

    if (kind === "vxlan_vni") {
      const v = asRecordOrNull(getRec(getRec(neutral, "overlays"), "vxlan_vnis")[name]);
      drillTitle.textContent = `VXLAN VNI ${name}`;
      const vVrf = str(v?.vrf);
      drillSub.innerHTML = `${v?.is_l3 ? pill("L3 VNI", "pill-accent") : pill("L2 VNI", "pill-purple")} ${v?.vlan ? drillChip("vlan", String(v.vlan), `VLAN ${str(v.vlan)}`, "", activeDev) : ""} ${vVrf ? drillChip("vrf", vVrf, `VRF ${vVrf}`, "", activeDev) : ""} ${activeDev ? drillChip("device", activeDev, activeDev, "", activeDev) : ""}`;
      if (!v) {
        drillBody.innerHTML = `<div class="nm-empty">VXLAN VNI <span class="mono">${escapeHtml(name)}</span> not defined.</div>`;
        return;
      }
      const evpn = asRecordArray(getRec(neutral, "overlays").local_evpn_type2_routes).filter(
        (r) => String(r.vni) === String(name),
      );
      const evpnTbl = evpn.length
        ? `<div class="nm-card"><div class="nm-card-title"><span>Local EVPN Type-2 Routes</span><span class="pill pill-purple mono">${evpn.length}</span></div>` +
          renderTable(
            ["MAC", "IP", "VTEP IP", "Origin"],
            evpn
              .map(
                (r) =>
                  `<tr><td class="mono">${escapeHtml(r.mac || "—")}</td><td class="mono">${escapeHtml(r.ip || "—")}</td><td class="mono">${escapeHtml(r.vtep_ip || "—")}</td><td class="mono">${escapeHtml(r.origin_node || "—")}</td></tr>`,
              )
              .join(""),
            200,
          ) +
          `</div>`
        : "";
      drillBody.innerHTML =
        renderKvCard("VNI Configuration", kvEntriesFrom(v), "", activeDev) +
        evpnTbl +
        rawJsonToggle("vxlan_vni", v, 220, 10);
      return;
    }

    if (kind === "qos_class_map") {
      const cm = asRecordOrNull(getRec(getRec(neutral, "services"), "qos_class_maps")[name]);
      drillTitle.textContent = `QoS Class-Map ${name}`;
      drillSub.innerHTML = `${pill("QoS Class-Map", "pill-warn")} ${cm?.match_mode ? pill(cm.match_mode, "mono") : ""} ${activeDev ? drillChip("device", activeDev, activeDev, "", activeDev) : ""}`;
      if (!cm) {
        drillBody.innerHTML = `<div class="nm-empty">QoS Class-Map <span class="mono">${escapeHtml(name)}</span> not defined.</div>`;
        return;
      }
      const clauses = asArray(cm.clauses);
      const clauseHtml = clauses.length
        ? `<div class="nm-card"><div class="nm-card-title"><span>Match Clauses</span><span class="pill pill-accent mono">${clauses.length}</span></div><div class="sv-chips">${clauses.map((cl) => formatQosClause(cl, activeDev)).join("")}</div></div>`
        : "";
      const refPms = objEntries(getRec(neutral, "services").qos_policy_maps)
        .filter(([, pm]) =>
          asRecordArray(getProp(pm, "classes")).some((c) => c.class_name === name),
        )
        .map(([pn]) => drillChip("qos_policy_map", pn, pn, "policy-chip-qos", activeDev));
      drillBody.innerHTML =
        renderKvCard(
          "Class-Map Metadata",
          [
            ["Match Mode", cm.match_mode || "—"],
            ["Class Type", cm.class_type || "—"],
            ["Description", cm.description || ""],
          ],
          "",
          activeDev,
        ) +
        clauseHtml +
        chipsCard("Referencing Policy-Maps", refPms, "pill-warn") +
        rawJsonToggle("qos_class_map", cm, 220, 10);
      return;
    }

    if (kind === "qos_policy_map" || kind === "qos_policy") {
      const pm = asRecordOrNull(getRec(getRec(neutral, "services"), "qos_policy_maps")[name]);
      if (!pm && getRec(getRec(neutral, "services"), "qos_class_maps")[name]) {
        return renderDrillContent({ ...entry, kind: "qos_class_map" });
      }
      drillTitle.textContent = `QoS Policy-Map ${name}`;
      drillSub.innerHTML = `${pill("QoS Policy-Map", "pill-warn")} ${activeDev ? drillChip("device", activeDev, activeDev, "", activeDev) : ""}`;
      if (!pm) {
        drillBody.innerHTML = `<div class="nm-empty">QoS Policy-Map <span class="mono">${escapeHtml(name)}</span> not defined.</div>`;
        return;
      }
      const classes = asRecordArray(pm.classes);
      const clsTbl = classes.length
        ? `<div class="nm-card"><div class="nm-card-title"><span>Policy Classes & Actions</span><span class="pill pill-warn mono">${classes.length}</span></div>` +
          renderTable(
            ["Class-Map", "Shaping / Policing / Queueing Actions"],
            classes
              .map((c) => {
                const cn = str(c.class_name);
                return `<tr><td>${drillChip("qos_class_map", cn, cn, "policy-chip-qos", activeDev)}</td><td>${formatQosActions(c, activeDev)}</td></tr>`;
              })
              .join(""),
            280,
          ) +
          `</div>`
        : "";
      const qosIfaces: string[] = [];
      for (const [iname, iface] of objEntries(neutral.interfaces)) {
        const svc = getRec(iface, "services");
        if (svc.service_policy_in === name)
          qosIfaces.push(drillChip("interface", iname, `${iname} (in)`, "", activeDev));
        if (svc.service_policy_out === name)
          qosIfaces.push(drillChip("interface", iname, `${iname} (out)`, "", activeDev));
      }
      drillBody.innerHTML =
        clsTbl +
        chipsCard("Applied On Interfaces", qosIfaces) +
        rawJsonToggle("qos_policy_map", pm, 220, 10);
      return;
    }

    if (kind === "security_zone") {
      const zone = asRecordOrNull(getRec(getRec(neutral, "security"), "security_zones")[name]);
      drillTitle.textContent = `Security Zone ${name}`;
      const zoneIfaces = asStringArray(zone?.interfaces).map((iname) =>
        drillChip("interface", iname, iname, "", activeDev),
      );
      const matchingPols = asRecordArray(getRec(neutral, "security").zone_policies).filter(
        (zp) =>
          zp.from_zone === name ||
          zp.to_zone === name ||
          (Array.isArray(zp.from_zones) && zp.from_zones.includes(name)) ||
          (Array.isArray(zp.to_zones) && zp.to_zones.includes(name)),
      );
      drillSub.innerHTML = [
        pill("Security Zone", "pill-accent"),
        pill(`${zoneIfaces.length} interface${zoneIfaces.length === 1 ? "" : "s"}`, "mono"),
        matchingPols.length
          ? pill(
              `${matchingPols.length} polic${matchingPols.length === 1 ? "y" : "ies"}`,
              "pill-warn mono",
            )
          : "",
        activeDev ? drillChip("device", activeDev, activeDev, "", activeDev) : "",
      ]
        .filter(Boolean)
        .join(" ");
      if (!zone) {
        drillBody.innerHTML = `<div class="nm-empty">Security Zone <span class="mono">${escapeHtml(name)}</span> not defined.</div>`;
        return;
      }
      const polTbl = matchingPols.length
        ? `<div class="nm-card"><div class="nm-card-title"><span>Zone Policies Referencing ${escapeHtml(name)}</span><span class="pill pill-warn mono">${matchingPols.length}</span></div>` +
          renderTable(
            ["Policy", "From Zone", "To Zone", "Action"],
            matchingPols
              .map((zp, i) => {
                const fzStr = str(zp.from_zone);
                const tzStr = str(zp.to_zone);
                const fz = fzStr
                  ? drillChip("security_zone", fzStr, fzStr, "", activeDev)
                  : '<span class="muted">any</span>';
                const tz = tzStr
                  ? drillChip("security_zone", tzStr, tzStr, "", activeDev)
                  : '<span class="muted">any</span>';
                const act = String(zp.action || "deny").toLowerCase();
                return `<tr><td class="mono">${escapeHtml(zp.name || `Policy #${i + 1}`)}</td><td>${fz}</td><td>${tz}</td><td>${pill(act, act === "permit" || act === "accept" ? "pill-ok" : "pill-err")}</td></tr>`;
              })
              .join(""),
            260,
          ) +
          `</div>`
        : "";
      drillBody.innerHTML =
        chipsCard("Member Interfaces", zoneIfaces) +
        renderKvCard(
          "Security Zone Details",
          kvEntriesFrom(zone, new Set(["name", "interfaces"])),
          "",
          activeDev,
        ) +
        polTbl +
        rawJsonToggle("security_zone", zone, 220, 10);
      return;
    }

    if (kind === "webfilter_profile" || kind === "virtual_server" || kind === "nac_user_role") {
      const lookupMap: Record<
        "webfilter_profile" | "virtual_server" | "nac_user_role",
        [unknown, string]
      > = {
        webfilter_profile: [
          getRec(getRec(neutral, "security"), "webfilter_profiles")[name],
          "Webfilter Profile",
        ],
        virtual_server: [
          getRec(getRec(neutral, "services"), "virtual_servers")[name],
          "Virtual Server",
        ],
        nac_user_role: [
          getRec(getRec(neutral, "services"), "nac_user_roles")[name],
          "NAC User Role",
        ],
      };
      const [obj, lbl] = lookupMap[kind];
      drillTitle.textContent = `${lbl} ${name}`;
      drillSub.innerHTML = `${pill(lbl, "pill-accent")} ${activeDev ? drillChip("device", activeDev, activeDev, "", activeDev) : ""}`;
      let refsHtml = "";
      if (kind === "webfilter_profile") {
        const refPols = asRecordArray(getRec(neutral, "security").zone_policies)
          .filter((zp) => zp.webfilter_profile === name)
          .map((zp, i) => {
            const fz = str(zp.from_zone);
            return fz
              ? drillChip(
                  "security_zone",
                  fz,
                  `${str(zp.name) || `Policy #${i + 1}`} (${fz})`,
                  "",
                  activeDev,
                )
              : `<span class="pill mono">${escapeHtml(zp.name || `Policy #${i + 1}`)}</span>`;
          });
        refsHtml = chipsCard("Referencing Zone Policies", refPols);
      } else if (kind === "nac_user_role") {
        const roleVlan = getProp(obj, "vlan_id");
        const roleVlanStr = roleVlan !== undefined && roleVlan !== null ? str(roleVlan) : "";
        const nacIfaces = collectNacInterfaces(neutral);
        const refIfaces = nacIfaces
          .filter(([, nacPol]) => {
            if (nacPol.critical_auth_action === name || nacPol.server_alive_action === name) {
              return true;
            }
            if (roleVlanStr) {
              return (
                (nacPol.auth_vlan !== undefined && str(nacPol.auth_vlan) === roleVlanStr) ||
                (nacPol.unauth_vlan !== undefined && str(nacPol.unauth_vlan) === roleVlanStr)
              );
            }
            return false;
          })
          .map(([ifName, nacPol]) =>
            drillChip(
              "interface",
              ifName,
              `${ifName} (${nacModeSummaryLabel(nacPol)})`,
              "",
              activeDev,
            ),
          );
        const allNacIfaces = nacIfaces.map(([ifName, nacPol]) =>
          drillChip(
            "interface",
            ifName,
            `${ifName} (${nacModeSummaryLabel(nacPol)})`,
            "",
            activeDev,
          ),
        );
        refsHtml =
          chipsCard("Referencing NAC Interfaces", refIfaces) +
          (refIfaces.length < allNacIfaces.length
            ? chipsCard("All NAC-Enabled Interfaces", allNacIfaces)
            : "");
      }
      drillBody.innerHTML = obj
        ? renderKvCard(`${lbl} Details`, kvEntriesFrom(obj, new Set(["name"])), "", activeDev) +
          refsHtml +
          rawJsonToggle(kind, obj, 220, 10)
        : `<div class="nm-empty">${escapeHtml(lbl)} <span class="mono">${escapeHtml(name)}</span> not defined.</div>`;
      return;
    }

    if (kind === "ospfv3_process" || kind === "eigrp_process" || kind === "rip_process") {
      const routing = getRec(neutral, "routing");
      const list = asRecordArray(
        kind === "ospfv3_process"
          ? routing.ospfv3_processes
          : kind === "eigrp_process"
            ? routing.eigrp_processes
            : routing.rip_processes,
      );
      const obj = list[Number(extra)] || list[0];
      const lbl = kind === "ospfv3_process" ? "OSPFv3" : kind === "eigrp_process" ? "EIGRP" : "RIP";
      drillTitle.textContent = `${lbl} Process ${name}`;
      drillBody.innerHTML = obj
        ? renderKvCard(`${lbl} Process Details`, kvEntriesFrom(obj), "", activeDev) +
          rawJsonToggle(kind, obj, 220, 10)
        : `<div class="nm-empty">${lbl} process not found.</div>`;
      return;
    }

    if (kind === "bgp_neighbor") {
      const procs = asRecordArray(getRec(neutral, "routing").bgp_processes);
      let proc: JsonObj | null = null;
      let nbr: JsonObj | null = null;
      if (extra?.includes(":")) {
        const [pi, ni] = extra.split(":").map(Number);
        proc = pi !== undefined ? (procs[pi] ?? null) : null;
        const list = Array.isArray(proc?.neighbors)
          ? asRecordArray(proc.neighbors)
          : objValues(proc?.neighbors).filter(isRecord);
        nbr = ni !== undefined ? (list[ni] ?? null) : null;
      }
      if (!nbr) {
        for (const p of procs) {
          const list = Array.isArray(p.neighbors)
            ? asRecordArray(p.neighbors)
            : objValues(p.neighbors).filter(isRecord);
          const found = list.find((n) => str(n.peer_ip || n.ip || n.address) === name);
          if (found) {
            proc = p;
            nbr = found;
            break;
          }
        }
      }
      if (!nbr) {
        drillBody.innerHTML = `<div class="nm-empty">BGP neighbor <span class="mono">${escapeHtml(name)}</span> not found.</div>`;
        return;
      }
      const pgName = str(nbr.peer_group);
      const pgObj = pgName ? asRecordOrNull(getRec(proc, "peer_groups")[pgName]) : null;
      const polChips = collectBgpNeighborPolicies(nbr, pgObj, activeDev);
      const auth =
        nbr.md5_password || nbr.password || pgObj?.password
          ? '<span class="secret-badge">🔒 REDACTED</span>'
          : "";
      const peerMatch = runtime.graph?.nodes?.find(
        (gn) => gn.id !== activeDev && String(gn.metadata?.iface_summary || "").includes(name),
      );
      const procVrf = str(proc?.vrf);
      drillTitle.textContent = `BGP Neighbor ${name}`;
      drillSub.innerHTML = [
        pill(`AS ${str(nbr.remote_as ?? pgObj?.remote_as ?? "?")}`, "pill-accent mono"),
        procVrf
          ? drillChip("vrf", procVrf, `VRF ${procVrf}`, "", activeDev)
          : pill("VRF default", "mono"),
        auth,
        peerMatch
          ? drillChip("device", peerMatch.id, `Jump to ${peerMatch.id} ↗`, "pill-ok", peerMatch.id)
          : "",
      ]
        .filter(Boolean)
        .join(" ");
      const rows = kvEntriesFrom(nbr, new Set(["peer_ip", "password", "md5_password"]));
      drillBody.innerHTML =
        chipsCard("Applied Policies", polChips) +
        renderKvCard("Neighbor Attributes", rows, "", activeDev) +
        rawJsonToggle("bgp_neighbor", nbr, 220, 10);
      return;
    }

    if (kind === "bgp_peer_group") {
      const procs = asRecordArray(getRec(neutral, "routing").bgp_processes);
      const proc =
        procs[Number(extra)] || procs.find((p) => Boolean(getRec(p, "peer_groups")[name]));
      const pg = proc ? asRecordOrNull(getRec(proc, "peer_groups")[name]) : null;
      if (!(proc && pg)) {
        drillBody.innerHTML = `<div class="nm-empty">Peer group <span class="mono">${escapeHtml(name)}</span> not defined.</div>`;
        return;
      }
      const members = (
        Array.isArray(proc.neighbors)
          ? asRecordArray(proc.neighbors)
          : objValues(proc.neighbors).filter(isRecord)
      ).filter((n) => n.peer_group === name);
      drillTitle.textContent = `BGP Peer Group ${name}`;
      drillBody.innerHTML =
        renderKvCard("Peer Group Settings", kvEntriesFrom(pg), "", activeDev) +
        chipsCard(
          "Member Neighbors",
          members.map((m) => {
            const mip = str(m.peer_ip || m.ip);
            return drillChip("bgp_neighbor", mip, mip, "", activeDev);
          }),
          "",
        );
      return;
    }

    if (kind === "interface") {
      const iface = asRecordOrNull(getRec(neutral, "interfaces")[name]);
      if (!iface) {
        drillBody.innerHTML = `<div class="nm-empty">Interface <span class="mono">${escapeHtml(name)}</span> not found on <span class="mono">${escapeHtml(activeDev)}</span>.</div>`;
        return;
      }
      const up = iface.enabled !== false;
      const polChips = collectInterfacePolicies(iface, activeDev);
      const zones = collectInterfaceZones(neutral, name);
      const zoneChips = zones.map((z) =>
        drillChip("security_zone", z, `Zone: ${z}`, "pill-accent", activeDev),
      );
      const lagMembers = collectLagMembers(neutral, name).map((m) =>
        drillChip("interface", m, m, "", activeDev),
      );
      const relChips: string[] = [];
      const sviMatch = /^vlan\s*(\d+)$/i.exec(name);
      const sviVid = sviMatch?.[1];
      if (sviVid && getRec(getRec(neutral, "switching"), "vlans")[sviVid]) {
        relChips.push(drillChip("vlan", sviVid, `VLAN ${sviVid}`, "", activeDev));
      }
      const lagParent = str(getRec(iface, "l2").lag_parent);
      if (lagParent) {
        relChips.push(drillChip("interface", lagParent, `LAG Parent: ${lagParent}`, "", activeDev));
      }
      asRecordArray(getRec(neutral, "routing").bgp_processes).forEach((proc, pIdx) => {
        const nbrs = Array.isArray(proc.neighbors)
          ? asRecordArray(proc.neighbors)
          : objValues(proc.neighbors).filter(isRecord);
        nbrs.forEach((n, nIdx) => {
          const ip = str(n.peer_ip || n.ip || n.address);
          if (ip && n.update_source === name) {
            relChips.push(
              drillChip("bgp_neighbor", ip, `BGP source → ${ip}`, "", activeDev, `${pIdx}:${nIdx}`),
            );
          }
        });
      });
      const ifaceVrf = str(getRec(iface, "l3").vrf);
      const ifaceNac = getNacPolicy(iface);
      drillTitle.textContent = `Interface ${name}`;
      drillSub.innerHTML = [
        up ? pill("up", "pill-ok") : pill("down", "pill-err"),
        ifaceVrf
          ? drillChip("vrf", ifaceVrf, `VRF ${ifaceVrf}`, "", activeDev)
          : pill("VRF default", "mono"),
        ifaceNac ? pill(`NAC: ${nacModeSummaryLabel(ifaceNac)}`, "pill-purple mono") : "",
        ...zoneChips,
        activeDev ? drillChip("device", activeDev, activeDev, "", activeDev) : "",
      ]
        .filter(Boolean)
        .join(" ");
      drillBody.innerHTML =
        chipsCard("Security Zones", zoneChips) +
        chipsCard("LAG Member Interfaces", lagMembers) +
        chipsCard("Related Entities", relChips) +
        chipsCard("Applied Policies & ACLs", polChips) +
        (ifaceNac ? renderInterfaceNacPolicyCard(ifaceNac, neutral, activeDev) : "") +
        renderKvCard(
          "Interface Configuration",
          kvEntriesFrom(iface, new Set(["name"])),
          "",
          activeDev,
        ) +
        rawJsonToggle("interface", iface, 220, 10);
      return;
    }

    if (kind === "vrf") {
      const def = asRecordOrNull(getRec(neutral, "vrfs")[name]);
      const memberIfaces = objEntries(neutral.interfaces)
        .filter(([, i]) => getRec(i, "l3").vrf === name)
        .map(([n]) => drillChip("interface", n, n, "", activeDev));
      const vrfProcs: string[] = [];
      asRecordArray(getRec(neutral, "routing").bgp_processes).forEach((p) => {
        if ((str(p.vrf) || "default") === name)
          vrfProcs.push(
            `<span class="pill pill-accent mono">BGP AS ${escapeHtml(p.local_as ?? "?")}</span>`,
          );
      });
      asRecordArray(getRec(neutral, "routing").ospf_processes).forEach((p, idx) => {
        if ((str(p.vrf) || "default") === name)
          vrfProcs.push(
            drillChip(
              "ospf_process",
              String(p.process_id || idx),
              `OSPF ${str(p.process_id || idx)}`,
              "",
              activeDev,
              String(idx),
            ),
          );
      });
      asRecordArray(getRec(neutral, "routing").isis_processes).forEach((p, idx) => {
        if ((str(p.vrf) || "default") === name)
          vrfProcs.push(
            drillChip(
              "isis_process",
              String(p.tag || idx),
              `IS-IS ${str(p.tag || idx)}`,
              "",
              activeDev,
              String(idx),
            ),
          );
      });
      const vrfVnis = objEntries(getRec(neutral, "overlays").vxlan_vnis)
        .filter(([, v]) => getProp(v, "vrf") === name)
        .map(([vni]) => drillChip("vxlan_vni", vni, `VNI ${vni}`, "pill-purple", activeDev));
      drillTitle.textContent = `VRF ${name}`;
      drillBody.innerHTML =
        (def
          ? renderKvCard("VRF Definition", kvEntriesFrom(def), "", activeDev)
          : `<div class="nm-empty">VRF <span class="mono">${escapeHtml(name)}</span> has no explicit VRF stanza.</div>`) +
        chipsCard("Member Interfaces", memberIfaces) +
        chipsCard("Routing Processes", vrfProcs) +
        chipsCard("L3 VXLAN VNIs", vrfVnis);
      return;
    }

    if (kind === "vlan") {
      const def = asRecordOrNull(getRec(getRec(neutral, "switching"), "vlans")[name]);
      const stpPrio = getRec(getRec(getRec(neutral, "switching"), "stp"), "vlan_priorities")[name];
      const assoc = collectVlanInterfaces(neutral, name);
      const l2Vnis = objEntries(getRec(neutral, "overlays").vxlan_vnis)
        .filter(([, v]) => String(getProp(v, "vlan") ?? "") === String(name))
        .map(([vni]) => drillChip("vxlan_vni", vni, `VNI ${vni}`, "pill-purple", activeDev));
      drillTitle.textContent = def?.name ? `VLAN ${name} — ${str(def.name)}` : `VLAN ${name}`;
      drillSub.innerHTML = [
        pill(def?.state || "active", "pill-ok"),
        pill(
          `${assoc.totalUnique} interface${assoc.totalUnique === 1 ? "" : "s"}`,
          "pill-accent mono",
        ),
        stpPrio !== undefined
          ? pill(
              `STP Priority ${str(stpPrio)}`,
              Number(stpPrio) <= 4096 ? "pill-ok mono" : "pill-warn mono",
            )
          : "",
        activeDev ? drillChip("device", activeDev, activeDev, "", activeDev) : "",
      ]
        .filter(Boolean)
        .join(" ");
      drillBody.innerHTML =
        (def ? renderKvCard("VLAN Definition", kvEntriesFrom(def), "", activeDev) : "") +
        chipsCard("L2 VXLAN VNIs", l2Vnis) +
        renderVlanAssociatedInterfacesHtml(neutral, name, activeDev);
      return;
    }

    if (kind === "ospf_process" || kind === "isis_process" || kind === "aaa_server_group") {
      const isAaa = kind === "aaa_server_group";
      const procList =
        kind === "ospf_process"
          ? asRecordArray(getRec(neutral, "routing").ospf_processes)
          : asRecordArray(getRec(neutral, "routing").isis_processes);
      const obj = isAaa
        ? asRecordOrNull(
            getRec(getRec(getRec(neutral, "management"), "aaa"), "server_groups")[name],
          )
        : procList[Number(extra)] || procList[0] || null;
      drillTitle.textContent = isAaa
        ? `AAA Server Group ${name}`
        : `${kind === "ospf_process" ? "OSPF" : "IS-IS"} Process ${name}`;
      let extraHtml = "";
      if (isAaa) {
        const aaa = getRec(getRec(neutral, "management"), "aaa");
        const usedBy: string[] = [];
        const matchGrp = (methods: unknown): boolean =>
          Array.isArray(methods) && methods.some((m) => m === `group ${name}` || m === name);
        asRecordArray(aaa.login_lists).forEach((l) => {
          if (matchGrp(l.methods))
            usedBy.push(`<span class="pill mono">login: ${escapeHtml(l.list_name)}</span>`);
        });
        asRecordArray(aaa.enable_lists).forEach((l) => {
          if (matchGrp(l.methods))
            usedBy.push(`<span class="pill mono">enable: ${escapeHtml(l.list_name)}</span>`);
        });
        asRecordArray(aaa.authorization_lists).forEach((l) => {
          if (matchGrp(l.methods))
            usedBy.push(
              `<span class="pill mono">authz ${escapeHtml(l.scope)}: ${escapeHtml(l.name)}</span>`,
            );
        });
        asRecordArray(aaa.accounting_lists).forEach((l) => {
          if (matchGrp(l.methods))
            usedBy.push(
              `<span class="pill mono">acct ${escapeHtml(l.scope)}: ${escapeHtml(l.name)}</span>`,
            );
        });
        extraHtml = chipsCard("Used By AAA Method Lists", usedBy);
      }
      drillBody.innerHTML = obj
        ? renderKvCard(
            isAaa ? "Server Group Details" : "Process Details",
            kvEntriesFrom(obj),
            "",
            activeDev,
          ) + extraHtml
        : `<div class="nm-empty">${isAaa ? "AAA server group" : "Process"} not found.</div>`;
      return;
    }

    drillBody.innerHTML = `<div class="nm-empty">No detail view available for ${escapeHtml(kind)}:${escapeHtml(name)}.</div>`;
  };

  const openDrillDown = (entry: DrillEntry, reset = false): void => {
    if (reset || !drillModal?.classList.contains("is-open")) drillHistory = [entry];
    else drillHistory.push(entry);
    void renderDrillContent(entry);
  };

  drillBack?.addEventListener("click", () => {
    if (drillHistory.length > 1) {
      drillHistory.pop();
      const last = drillHistory[drillHistory.length - 1];
      if (last) void renderDrillContent(last);
    }
  });

  // Delegated click handler for all clickable chips & drill-down rows across the entire Studio UI
  document.addEventListener("click", (ev) => {
    const target = ev.target;
    if (!(target instanceof Element)) return;
    const navBtn = target.closest("[data-nav-domain]");
    if (navBtn) {
      ev.preventDefault();
      ev.stopPropagation();
      const targetDom = navBtn.getAttribute("data-nav-domain") || "";
      const scrollTarget = navBtn.getAttribute("data-nav-scroll") || "";
      if (targetDom) {
        const modalScope =
          navBtn.closest("#model-modal-body") ||
          navBtn.closest("[data-nm-modal-body]")?.parentElement;
        const modalTab = modalScope?.querySelector(`[data-nm-modal-tab="${targetDom}"]`);
        if (modalTab instanceof HTMLElement) {
          modalTab.click();
        } else {
          const expTab = document.querySelector(
            `#explorer-domain-tabs [data-domain-tab="${targetDom}"]`,
          );
          if (expTab instanceof HTMLElement) expTab.click();
        }
        if (scrollTarget) {
          const el = document.querySelector(`[data-testid="${scrollTarget}"]`);
          if (el instanceof HTMLElement && typeof el.scrollIntoView === "function") {
            el.scrollIntoView({ behavior: "smooth", block: "nearest" });
          }
        }
      }
      return;
    }
    const chip = target.closest("button[data-drill-kind], a[data-drill-kind]");
    if (chip) {
      ev.preventDefault();
      ev.stopPropagation();
      openDrillDown(
        {
          kind: chip.getAttribute("data-drill-kind") || "",
          name: chip.getAttribute("data-drill-name") || "",
          device: chip.getAttribute("data-drill-device") || "",
          extra: chip.getAttribute("data-drill-extra") || "",
          label: chip.textContent?.trim() || chip.getAttribute("data-drill-name") || "",
        },
        !drillModal?.classList.contains("is-open"),
      );
      return;
    }
    const row = target.closest("tr[data-drill-kind]");
    if (row && !target.closest("button, a, input")) {
      openDrillDown(
        {
          kind: row.getAttribute("data-drill-kind") || "",
          name: row.getAttribute("data-drill-name") || "",
          device: row.getAttribute("data-drill-device") || "",
          extra: row.getAttribute("data-drill-extra") || "",
          label: row.getAttribute("data-drill-name") || "",
        },
        !drillModal?.classList.contains("is-open"),
      );
    }
  });

  return {
    modelModal,
    modelModalTitle,
    modelModalSub,
    modelModalBody,
    closeModelModal,
    closeDrillModal,
    openDrillDown,
  };
}
