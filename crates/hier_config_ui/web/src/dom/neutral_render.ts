import {
  collectBgpNeighborPolicies,
  collectInterfaceNacBadges,
  collectInterfacePolicies,
  collectInterfaceZones,
  collectNacInterfaces,
  collectVlanInterfaces,
  compressVlanRanges,
  drillChip,
  drillRow,
  formatIpProto,
  formatQosActions,
  formatQosClause,
  formatTrackKind,
  formatVlanRange,
  formatVlanUsageBadges,
  getNacPolicy,
  hasDeviceNac,
  kvEntriesFrom,
  kvGrid,
  nacModeSummaryLabel,
  renderBuckets,
  renderKvCard,
  renderRemainingKeysHtml,
  renderSecretsInventoryHtml,
  renderSecurityNacBanner,
  renderStructuredValue,
  renderTable,
  renderVlanSetHtml,
  vrfCell,
} from "./neutral_helpers";
import {
  asArray,
  asRecord,
  asRecordArray,
  asRecordOrNull,
  asStringArray,
  domainCount,
  escapeHtml,
  getProp,
  getRec,
  isEmptyVal,
  isRecord,
  type JsonObj,
  objEntries,
  objKeys,
  objValues,
  pill,
  str,
  type UsageIndex,
} from "./types";

export const renderNeutralDomainHtml = (
  neutral: JsonObj | null | undefined,
  domain: string,
  deviceName: string,
  usage: UsageIndex | null = null,
): string => {
  const dev = deviceName || "";
  const rawData = neutral?.[domain];
  const hasSecrets = Boolean(isRecord(neutral?.secrets) && Object.keys(neutral.secrets).length);
  const hasNac = hasDeviceNac(neutral);
  if (
    (!rawData || domainCount(neutral, domain) === 0) &&
    !(domain === "management" && hasSecrets) &&
    !((domain === "security" || domain === "services") && hasNac)
  ) {
    return `<div class="nm-empty">No <strong>${escapeHtml(domain)}</strong> configuration modeled on <span class="mono">${escapeHtml(dev || "this device")}</span>.</div>`;
  }
  const data = asRecord(rawData);

  if (domain === "system") {
    const handled = new Set(["hostname", "device_role", "ip_forwarding"]);
    let html = renderKvCard(
      "System Identity",
      kvEntriesFrom(data),
      '<span class="pill pill-accent">Ring 1</span>',
      dev,
    );
    if (hasSecrets) html += renderSecretsInventoryHtml(neutral);
    if (neutral?.custom && !isEmptyVal(neutral.custom)) {
      html += renderKvCard(
        "Custom Metadata",
        kvEntriesFrom(neutral.custom),
        '<span class="pill mono">custom</span>',
        dev,
      );
    }
    html += renderRemainingKeysHtml(data, handled, dev);
    return html;
  }

  if (domain === "vrfs") {
    return renderTable(
      ["VRF", "RD", "Import RTs", "Export RTs", "Details"],
      Object.entries(data)
        .map(([name, vRaw]) => {
          const v = asRecord(vRaw);
          const rd = str(v.rd || v.route_distinguisher, "—");
          const imp =
            Array.isArray(v.import_route_targets) && v.import_route_targets.length
              ? renderStructuredValue(v.import_route_targets, { device: dev })
              : '<span class="muted">—</span>';
          const exp =
            Array.isArray(v.export_route_targets) && v.export_route_targets.length
              ? renderStructuredValue(v.export_route_targets, { device: dev })
              : '<span class="muted">—</span>';
          const extra = str(v.description) || (v.leak_policy ? "leak-policy" : "—");
          return drillRow(
            "vrf",
            name,
            dev,
            `<td class="mono"><strong>${escapeHtml(name)}</strong></td><td class="mono">${escapeHtml(rd)}</td><td>${imp}</td><td>${exp}</td><td class="muted">${escapeHtml(extra)}</td>`,
          );
        })
        .join(""),
      360,
    );
  }

  if (domain === "interfaces") {
    const nacRoleNames = new Set(objKeys(getRec(neutral, "services").nac_user_roles));
    return renderTable(
      [
        "Interface",
        "Admin",
        "VRF",
        "IPv4 / IPv6",
        "VLAN / Trunk",
        "MTU",
        "Policies & ACLs",
        "Description",
      ],
      Object.entries(data)
        .map(([name, ifaceRaw]) => {
          const iface = asRecord(ifaceRaw);
          const stPill =
            iface.enabled !== false
              ? '<span class="pill pill-ok">up</span>'
              : '<span class="pill pill-err">down</span>';
          const l3 = getRec(iface, "l3");
          const ips =
            [...asStringArray(l3.ipv4_addresses), ...asStringArray(l3.ipv6_addresses)].join(", ") ||
            "—";
          const l2 = getRec(iface, "l2");
          const svc = getRec(iface, "services");
          const voiceVlan = svc.voice_vlan ?? l2.voice_vlan;
          const vlanParts: string[] = [];
          if (l2.mode) vlanParts.push(`<span class="pill mono">${escapeHtml(l2.mode)}</span>`);
          if (l2.access_vlan)
            vlanParts.push(
              drillChip("vlan", String(l2.access_vlan), `vlan ${str(l2.access_vlan)}`, "", dev),
            );
          if (voiceVlan)
            vlanParts.push(
              drillChip("vlan", String(voiceVlan), `voice ${str(voiceVlan)}`, "", dev),
            );
          if (l2.native_vlan)
            vlanParts.push(
              drillChip("vlan", String(l2.native_vlan), `native ${str(l2.native_vlan)}`, "", dev),
            );
          if (Array.isArray(l2.allowed_vlans) && l2.allowed_vlans.length) {
            const ranges = compressVlanRanges(l2.allowed_vlans);
            const preview =
              ranges.slice(0, 2).map(formatVlanRange).join(", ") + (ranges.length > 2 ? ", …" : "");
            vlanParts.push(
              `<span class="pill mono" title="${escapeHtml(ranges.map(formatVlanRange).join(", "))}">allowed: ${escapeHtml(preview)} (${l2.allowed_vlans.length})</span>`,
            );
          }
          const vlanCell = vlanParts.length
            ? `<div class="sv-chips">${vlanParts.join("")}</div>`
            : '<span class="muted">—</span>';
          const polChips = collectInterfacePolicies(iface, dev);
          const nacPol = getNacPolicy(iface);
          if (nacPol) {
            polChips.push(...collectInterfaceNacBadges(nacPol, nacRoleNames, dev));
          }
          for (const zName of collectInterfaceZones(neutral, name)) {
            polChips.unshift(
              drillChip("security_zone", zName, `zone: ${zName}`, "pill-accent", dev),
            );
          }
          const polCell = polChips.length
            ? `<div class="sv-chips">${polChips.join("")}</div>`
            : '<span class="muted">—</span>';
          return drillRow(
            "interface",
            name,
            dev,
            `<td class="mono"><strong>${escapeHtml(name)}</strong></td><td>${stPill}</td><td>${vrfCell(l3.vrf, dev)}</td><td class="mono">${escapeHtml(ips)}</td><td>${vlanCell}</td><td class="mono">${escapeHtml(iface.mtu ?? "—")}</td><td>${polCell}</td><td class="muted">${escapeHtml(iface.description || "—")}</td>`,
          );
        })
        .join(""),
      400,
    );
  }

  if (domain === "routing") {
    const handled = new Set([
      "bgp_processes",
      "ospf_processes",
      "ospfv3_processes",
      "isis_processes",
      "eigrp_processes",
      "rip_processes",
      "static_routes",
      "bfd_profiles",
      "track_objects",
      "multicast",
    ]);
    let html = "";
    asRecordArray(data.bgp_processes).forEach((p, pIdx) => {
      const nbrs = Array.isArray(p.neighbors)
        ? asRecordArray(p.neighbors)
        : objValues(p.neighbors).filter(isRecord);
      const pgMap = asRecord(p.peer_groups);
      const nbrTbl = nbrs.length
        ? renderTable(
            ["Neighbor", "Remote AS", "Description", "Policy / BFD / Auth"],
            nbrs
              .map((n, nIdx) => {
                const peerIp = str(n.peer_ip || n.ip || n.address, "—");
                const pgName = str(n.peer_group);
                const pgObj = pgName ? asRecordOrNull(pgMap[pgName]) : null;
                const auth =
                  n.md5_password || n.password || pgObj?.password
                    ? '<span class="secret-badge">🔒 REDACTED</span>'
                    : "";
                const polChips = collectBgpNeighborPolicies(n, pgObj, dev);
                if (pgName)
                  polChips.unshift(
                    drillChip("bgp_peer_group", pgName, `pg: ${pgName}`, "", dev, String(pIdx)),
                  );
                const bfdProf = str(n.bfd_profile || pgObj?.bfd_profile);
                if (bfdProf)
                  polChips.push(drillChip("bfd_profile", bfdProf, `bfd: ${bfdProf}`, "", dev));
                const polCell =
                  polChips.length || auth
                    ? `<div class="sv-chips">${polChips.join("")}${auth}</div>`
                    : '<span class="muted">—</span>';
                return drillRow(
                  "bgp_neighbor",
                  peerIp,
                  dev,
                  `<td class="mono"><strong>${escapeHtml(peerIp)}</strong></td><td class="mono">${escapeHtml(n.remote_as ?? pgObj?.remote_as ?? "—")}</td><td class="muted">${escapeHtml(n.description || "—")}</td><td>${polCell}</td>`,
                  `${pIdx}:${nIdx}`,
                );
              })
              .join(""),
            260,
            "bgp-nbr-table",
          )
        : "";
      html +=
        `<div class="nm-card"><div class="nm-card-title"><span>BGP Process · AS ${escapeHtml(p.local_as)}</span><span class="pill pill-accent mono">${nbrs.length} neighbor(s)</span></div>` +
        kvGrid(
          [
            ["Router ID", p.router_id || "—"],
            ["VRF", p.vrf || "default"],
          ],
          "margin-bottom:8px;",
          dev,
        ) +
        nbrTbl +
        `</div>`;
    });
    asRecordArray(data.ospf_processes).forEach((o, oIdx) => {
      const areas = Array.isArray(o.areas) ? o.areas : objEntries(o.areas);
      const badge = drillChip(
        "ospf_process",
        String(o.process_id ?? oIdx),
        "Inspect OSPF ↗",
        "pill-ok",
        dev,
        String(oIdx),
      );
      html += renderKvCard(
        `OSPF Process ${str(o.process_id)}`,
        [
          ["Router ID", o.router_id || "—"],
          ["VRF", o.vrf || "default"],
          ["Areas", areas.length],
          [
            "Reference BW",
            o.reference_bandwidth_mbps ? `${str(o.reference_bandwidth_mbps)} Mbps` : "",
          ],
          ["BFD Profile", o.bfd_profile || ""],
        ],
        badge,
        dev,
      );
    });
    asRecordArray(data.ospfv3_processes).forEach((o, oIdx) => {
      const areas = Array.isArray(o.areas) ? o.areas : objEntries(o.areas);
      const ifaces = objKeys(o.interfaces);
      const badge = drillChip(
        "ospfv3_process",
        String(o.process_id ?? oIdx),
        "Inspect OSPFv3 ↗",
        "pill-ok",
        dev,
        String(oIdx),
      );
      html += renderKvCard(
        `OSPFv3 Process ${str(o.process_id)}`,
        [
          ["Router ID", o.router_id || "—"],
          ["VRF", o.vrf || "default"],
          ["Address Family", o.address_family || "ipv6"],
          ["Areas", areas.length],
          ["Interfaces", ifaces.length],
          ["Passive Interfaces", o.passive_interfaces],
        ],
        badge,
        dev,
      );
    });
    asRecordArray(data.isis_processes).forEach((is, iIdx) => {
      const badge = drillChip(
        "isis_process",
        String(is.tag || is.name || iIdx),
        "Inspect IS-IS ↗",
        "pill-purple",
        dev,
        String(iIdx),
      );
      html += renderKvCard(
        `IS-IS Process ${str(is.tag || is.name)}`,
        [
          ["NET", is.net || (Array.isArray(is.nets) && is.nets.join(", ")) || "—"],
          ["Level", is.level || "—"],
          ["VRF", is.vrf || "default"],
          ["BFD Profile", is.bfd_profile || ""],
        ],
        badge,
        dev,
      );
    });
    asRecordArray(data.eigrp_processes).forEach((eg, eIdx) => {
      const badge = drillChip(
        "eigrp_process",
        String(eg.asn ?? eIdx),
        "Inspect EIGRP ↗",
        "pill-accent",
        dev,
        String(eIdx),
      );
      html += renderKvCard(
        `EIGRP Process · AS ${str(eg.asn)}`,
        [
          ["Router ID", eg.router_id || "—"],
          ["VRF", eg.vrf || "default"],
          ["Wide Metrics", eg.wide_metrics],
          ["Auto Summary", eg.auto_summary],
          [
            "Internal / External AD",
            `${str(eg.internal_ad ?? 90)} / ${str(eg.external_ad ?? 170)}`,
          ],
          ["Networks", eg.networks],
          ["Passive Interfaces", eg.passive_interfaces],
        ],
        badge,
        dev,
      );
    });
    asRecordArray(data.rip_processes).forEach((rp, rIdx) => {
      const badge = drillChip(
        "rip_process",
        String(rp.vrf || rIdx),
        "Inspect RIP ↗",
        "pill-warn",
        dev,
        String(rIdx),
      );
      html += renderKvCard(
        `RIP Process (v${str(rp.version ?? 2)})`,
        [
          ["VRF", rp.vrf || "default"],
          ["Admin Distance", rp.admin_distance ?? "—"],
          ["Default Metric", rp.default_metric ?? "—"],
          ["Networks", rp.networks],
          ["Passive Interfaces", rp.passive_interfaces],
        ],
        badge,
        dev,
      );
    });
    const statics = asRecordArray(data.static_routes);
    if (statics.length) {
      html +=
        `<div class="nm-card"><div class="nm-card-title"><span>Static Routes</span><span class="pill mono">${statics.length}</span></div>` +
        renderTable(
          ["Prefix", "Next-Hop / Interface", "VRF", "AD", "Track"],
          statics
            .slice(0, 60)
            .map((r) => {
              const nh = isRecord(r.next_hop)
                ? [r.next_hop.type, r.next_hop.address, r.next_hop.interface, r.next_hop.vrf]
                    .filter(Boolean)
                    .join(" ")
                : str(r.next_hop || r.next_hop_ip || r.next_hop_interface, "—");
              const trk =
                r.track_id !== undefined && r.track_id !== null
                  ? drillChip(
                      "track_object",
                      String(r.track_id),
                      `Track ${str(r.track_id)}`,
                      "",
                      dev,
                    )
                  : '<span class="muted">—</span>';
              return `<tr><td class="mono">${escapeHtml(r.prefix || r.network || "—")}</td><td class="mono">${escapeHtml(nh)}</td><td>${vrfCell(r.vrf, dev)}</td><td class="mono">${escapeHtml(r.admin_distance ?? r.preference ?? "—")}</td><td>${trk}</td></tr>`;
            })
            .join(""),
          200,
        ) +
        `</div>`;
    }
    const bfdEntries = objEntries(data.bfd_profiles);
    if (bfdEntries.length) {
      html +=
        `<div class="nm-card" data-testid="routing-bfd-profiles"><div class="nm-card-title"><span>BFD Profiles</span><span class="pill pill-accent mono">${bfdEntries.length}</span></div>` +
        renderTable(
          ["Profile", "Min TX (ms)", "Min RX (ms)", "Multiplier", "Echo Mode", "Auth"],
          bfdEntries
            .map(([name, profRaw]) => {
              const prof = asRecord(profRaw);
              const t = getRec(prof, "timers");
              const auth = prof.authentication_key
                ? '<span class="secret-badge">🔒 REDACTED</span>'
                : '<span class="muted">—</span>';
              return drillRow(
                "bfd_profile",
                name,
                dev,
                `<td class="mono"><strong>${escapeHtml(name)}</strong></td><td class="mono">${escapeHtml(t.desired_min_tx_ms ?? "—")}</td>` +
                  `<td class="mono">${escapeHtml(t.required_min_rx_ms ?? "—")}</td><td class="mono">${escapeHtml(t.detect_multiplier ?? "—")}</td>` +
                  `<td>${t.echo_mode ? '<span class="pill pill-ok">echo</span>' : '<span class="muted">off</span>'}</td><td>${auth}</td>`,
              );
            })
            .join(""),
          220,
        ) +
        `</div>`;
    }
    const trackEntries = objEntries(data.track_objects);
    if (trackEntries.length) {
      html +=
        `<div class="nm-card" data-testid="routing-track-objects"><div class="nm-card-title"><span>Track Objects (IP SLA / Object Tracking)</span><span class="pill pill-accent mono">${trackEntries.length}</span></div>` +
        renderTable(
          ["Track ID", "Kind / Target", "Default State"],
          trackEntries
            .map(([id, objRaw]) => {
              const obj = asRecord(objRaw);
              const tid = String(obj.id ?? id);
              return drillRow(
                "track_object",
                tid,
                dev,
                `<td class="mono"><strong>${escapeHtml(tid)}</strong></td>` +
                  `<td>${formatTrackKind(obj.kind, dev)}</td>` +
                  `<td>${obj.default_up === false ? '<span class="pill pill-err">down</span>' : '<span class="pill pill-ok">up</span>'}</td>`,
              );
            })
            .join(""),
          220,
        ) +
        `</div>`;
    }
    if (isRecord(data.multicast) && !isEmptyVal(data.multicast)) {
      const mc = data.multicast;
      const mcHandled = new Set([
        "vrfs",
        "interfaces",
        "igmp_snooping_vlans",
        "mbgp",
        "mvpn_bgp",
        "mpls",
        "evpn",
      ]);
      let mcHtml = "";
      const mcVrfs = objEntries(mc.vrfs);
      if (mcVrfs.length) {
        mcHtml +=
          `<div class="nm-card"><div class="nm-card-title"><span>Multicast VRF Routing (PIM / RP / MSDP / MVPN)</span><span class="pill pill-accent mono">${mcVrfs.length}</span></div>` +
          renderTable(
            ["VRF", "IPv4 / IPv6", "RPF / ECMP", "SSM", "Static RPs / Discovery", "MSDP / MVPN"],
            mcVrfs
              .map(([vrfName, vcRaw]) => {
                const vc = asRecord(vcRaw);
                const rpCfg = getRec(vc, "rp_config");
                const rps = asRecordArray(rpCfg.static_rps);
                const rpSummary = rps.length
                  ? rps
                      .map(
                        (r) =>
                          `${str(r.address || r.rp_address, "?")}${r.group_acl ? ` (${str(r.group_acl)})` : ""}`,
                      )
                      .join(", ")
                  : rpCfg.bsr_candidate
                    ? "BSR"
                    : rpCfg.auto_rp_listener
                      ? "Auto-RP"
                      : "—";
                const msdpMvpn =
                  [
                    vc.msdp && !isEmptyVal(vc.msdp) ? pill("MSDP", "pill-purple") : "",
                    vc.mvpn && !isEmptyVal(vc.mvpn) ? pill("MVPN", "pill-accent") : "",
                  ]
                    .filter(Boolean)
                    .join(" ") || '<span class="muted">—</span>';
                return (
                  `<tr><td>${vrfCell(vrfName, dev)}</td>` +
                  `<td>${vc.enabled ? pill("IPv4", "pill-ok") : ""}${vc.ipv6_enabled ? ` ${pill("IPv6", "pill-ok")}` : !vc.enabled ? '<span class="muted">off</span>' : ""}</td>` +
                  `<td class="mono">${escapeHtml([vc.rpf_lookup_mode, vc.multipath_mode].filter(Boolean).join(" / ") || "—")}</td>` +
                  `<td>${vc.ssm_enabled ? pill("SSM", "pill-ok") : '<span class="muted">off</span>'}</td>` +
                  `<td class="mono">${escapeHtml(rpSummary)}</td><td>${msdpMvpn}</td></tr>`
                );
              })
              .join(""),
            240,
          ) +
          `</div>`;
      }
      const mcIfaces = objEntries(mc.interfaces);
      if (mcIfaces.length) {
        mcHtml +=
          `<div class="nm-card"><div class="nm-card-title"><span>PIM / IGMP Interfaces</span><span class="pill pill-accent mono">${mcIfaces.length}</span></div>` +
          renderTable(
            ["Interface", "PIM Mode (v4/v6)", "DR Prio / Hello", "BFD", "IGMP", "Boundary ACL"],
            mcIfaces
              .map(([ifName, icRaw]) => {
                const ic = asRecord(icRaw);
                const mode = [ic.pim_mode, ic.pim_v6_mode].filter(Boolean).join(" / ") || "—";
                const igmp = ic.igmp_enabled
                  ? pill(`v${str(ic.igmp_version || 2)}`, "pill-ok")
                  : '<span class="muted">off</span>';
                const bAcl = str(ic.boundary_acl);
                const acl = bAcl
                  ? drillChip("ipv4_acl", bAcl, bAcl, "policy-chip-in", dev)
                  : '<span class="muted">—</span>';
                return (
                  `<tr><td>${drillChip("interface", ifName, ifName, "", dev)}</td>` +
                  `<td class="mono">${escapeHtml(mode)}</td>` +
                  `<td class="mono">${escapeHtml(`${str(ic.dr_priority ?? "—")} / ${str(ic.hello_interval_secs ?? "—")}s`)}</td>` +
                  `<td>${ic.bfd_enabled ? pill("BFD", "pill-ok") : '<span class="muted">—</span>'}</td>` +
                  `<td>${igmp}</td><td>${acl}</td></tr>`
                );
              })
              .join(""),
            240,
          ) +
          `</div>`;
      }
      const igmpVlans = objEntries(mc.igmp_snooping_vlans);
      if (igmpVlans.length) {
        mcHtml +=
          `<div class="nm-card"><div class="nm-card-title"><span>IGMP Snooping VLANs</span><span class="pill mono">${igmpVlans.length}</span></div>` +
          renderTable(
            ["VLAN", "Details"],
            igmpVlans
              .map(
                ([vid, vcfg]) =>
                  `<tr><td>${drillChip("vlan", vid, `VLAN ${vid}`, "", dev)}</td><td>${renderStructuredValue(vcfg, { device: dev })}</td></tr>`,
              )
              .join(""),
            200,
          ) +
          `</div>`;
      }
      if (mc.mpls && !isEmptyVal(mc.mpls)) {
        mcHtml += renderKvCard(
          "MPLS Multicast / mLDP / BIER",
          kvEntriesFrom(mc.mpls),
          '<span class="pill pill-purple">BIER / mLDP</span>',
          dev,
        );
      }
      if (mc.mbgp && !isEmptyVal(mc.mbgp))
        mcHtml += renderKvCard("Multicast BGP (MBGP)", kvEntriesFrom(mc.mbgp), "", dev);
      if (mc.mvpn_bgp && !isEmptyVal(mc.mvpn_bgp))
        mcHtml += renderKvCard("MVPN BGP", kvEntriesFrom(mc.mvpn_bgp), "", dev);
      if (mc.evpn && !isEmptyVal(mc.evpn))
        mcHtml += renderKvCard("EVPN Multicast", kvEntriesFrom(mc.evpn), "", dev);
      mcHtml += renderRemainingKeysHtml(mc, mcHandled, dev);
      if (mcHtml) html += `<div data-testid="routing-multicast">${mcHtml}</div>`;
    }
    html += renderRemainingKeysHtml(data, handled, dev);
    return html || `<div class="nm-empty">No routing entries modeled.</div>`;
  }

  if (domain === "policy") {
    const handled = new Set([
      "route_policies",
      "prefix_lists",
      "community_lists",
      "as_path_lists",
      "route_conditions",
    ]);
    const html =
      renderBuckets(
        data,
        [
          ["route_policies", "Route Maps / Route Policies"],
          ["prefix_lists", "Prefix Lists"],
          ["community_lists", "Community Lists"],
          ["as_path_lists", "AS-Path Lists"],
          ["route_conditions", "Route Conditions"],
        ],
        "#",
        ["statements", "terms", "entries", "rules"],
        "",
        dev,
        usage,
      ) + renderRemainingKeysHtml(data, handled, dev);
    return html || `<div class="nm-empty">No route policies configured on this device.</div>`;
  }

  if (domain === "switching") {
    const handled = new Set(["vlans", "stp", "mlag", "transparent_bridges"]);
    let html = "";
    const vlans = objEntries(data.vlans).sort(([a], [b]) => Number(a) - Number(b));
    if (vlans.length) {
      html +=
        `<div class="nm-card"><div class="nm-card-title"><span>VLANs</span><span class="pill pill-accent mono">${vlans.length}</span></div>` +
        renderTable(
          ["VLAN ID", "Name", "State", "Associated Interfaces"],
          vlans
            .map(([id, vRaw]) => {
              const v = asRecord(vRaw);
              const assocBadges = formatVlanUsageBadges(collectVlanInterfaces(neutral, id));
              return drillRow(
                "vlan",
                id,
                dev,
                `<td class="mono"><strong>${escapeHtml(id)}</strong></td><td class="mono">${escapeHtml(v.name || "—")}</td><td><span class="pill pill-ok">${escapeHtml(v.state || "active")}</span></td><td>${assocBadges}</td>`,
              );
            })
            .join(""),
          260,
        ) +
        `</div>`;
    }
    if (data.stp)
      html += renderKvCard(
        "Spanning Tree (STP)",
        kvEntriesFrom(data.stp),
        '<span class="pill pill-warn">STP</span>',
        dev,
      );
    if (data.mlag)
      html += renderKvCard(
        "MLAG / vPC",
        kvEntriesFrom(data.mlag),
        '<span class="pill pill-accent">MLAG</span>',
        dev,
      );
    const bridges = asRecordArray(data.transparent_bridges);
    if (bridges.length) {
      html +=
        `<div class="nm-card" data-testid="switching-transparent-bridges"><div class="nm-card-title"><span>Transparent Bridges</span><span class="pill pill-purple mono">${bridges.length}</span></div>` +
        renderTable(
          [
            "Name",
            "Ingress Interface",
            "Egress Interface",
            "Inline ACL",
            "VLAN Filter",
            "DSCP / Fail-Open",
          ],
          bridges
            .map((b) => {
              const ingIf = str(b.ingress_iface);
              const egrIf = str(b.egress_iface);
              const inAcl = str(b.inline_acl);
              const ing = ingIf
                ? drillChip("interface", ingIf, ingIf, "", dev)
                : '<span class="muted">—</span>';
              const egr = egrIf
                ? drillChip("interface", egrIf, egrIf, "", dev)
                : '<span class="muted">—</span>';
              const acl = inAcl
                ? drillChip("ipv4_acl", inAcl, inAcl, "policy-chip-in", dev)
                : '<span class="muted">—</span>';
              const vf =
                Array.isArray(b.vlan_filter) && b.vlan_filter.length
                  ? renderVlanSetHtml(b.vlan_filter, dev)
                  : '<span class="muted">all</span>';
              const extra =
                [
                  b.rewrite_dscp !== undefined && b.rewrite_dscp !== null
                    ? pill(`DSCP ${str(b.rewrite_dscp)}`, "mono")
                    : "",
                  b.fail_open ? pill("fail-open", "pill-warn") : "",
                ]
                  .filter(Boolean)
                  .join(" ") || '<span class="muted">—</span>';
              return `<tr><td class="mono"><strong>${escapeHtml(b.name || "—")}</strong></td><td>${ing}</td><td>${egr}</td><td>${acl}</td><td>${vf}</td><td>${extra}</td></tr>`;
            })
            .join(""),
          220,
        ) +
        `</div>`;
    }
    html += renderRemainingKeysHtml(data, handled, dev);
    return html || `<div class="nm-empty">No switching configuration modeled.</div>`;
  }

  if (domain === "security") {
    const handled = new Set([
      "ipv4_acls",
      "ipv6_acls",
      "network_object_groups",
      "service_object_groups",
      "security_zones",
      "nat_pools",
      "nat_rules",
      "application_groups",
      "zone_policies",
      "webfilter_profiles",
      "firewall_sessions",
    ]);
    let html =
      renderSecurityNacBanner(neutral, dev) +
      renderBuckets(
        data,
        [
          ["ipv4_acls", "IPv4 Access Control Lists", "pill-accent"],
          ["ipv6_acls", "IPv6 Access Control Lists", "pill-accent"],
          ["network_object_groups", "Network Object Groups", "pill-purple"],
          ["service_object_groups", "Service Object Groups", "pill-purple"],
          ["security_zones", "Security Zones", "pill-purple"],
        ],
        "Rule #",
        ["lines", "rules", "entries"],
        " rules",
        dev,
        usage,
      );

    const natPools = objEntries(data.nat_pools);
    if (natPools.length) {
      html +=
        `<div class="nm-card" data-testid="security-nat-pools"><div class="nm-card-title"><span>NAT Pools</span><span class="pill pill-ok mono">${natPools.length}</span></div>` +
        renderTable(
          ["Pool Name", "Start IP", "End IP", "Prefix Len"],
          natPools
            .map(([name, npRaw]) => {
              const np = asRecord(npRaw);
              return drillRow(
                "nat_pool",
                name,
                dev,
                `<td class="mono"><strong>${escapeHtml(name)}</strong></td><td class="mono">${escapeHtml(np.start_ip || "—")}</td>` +
                  `<td class="mono">${escapeHtml(np.end_ip || "—")}</td><td class="mono">${escapeHtml(np.prefix_len !== undefined && np.prefix_len !== null ? `/${str(np.prefix_len)}` : "—")}</td>`,
              );
            })
            .join(""),
          220,
        ) +
        `</div>`;
    }
    const natRules = asRecordArray(data.nat_rules);
    if (natRules.length) {
      html +=
        `<div class="nm-card" data-testid="security-nat-rules"><div class="nm-card-title"><span>NAT Rules</span><span class="pill pill-ok mono">${natRules.length}</span></div>` +
        renderTable(
          ["Rule", "Direction / Kind", "Match", "Translation / Pool", "Interface / VRF"],
          natRules
            .map((r, idx) => {
              const mAcl = str(r.match_acl);
              const mRm = str(r.match_route_map);
              const poolName = str(r.pool_name);
              const rIface = str(r.interface);
              const matchParts = [
                mAcl ? drillChip("ipv4_acl", mAcl, `acl: ${mAcl}`, "policy-chip-in", dev) : "",
                mRm ? drillChip("route_policy", mRm, `rm: ${mRm}`, "", dev) : "",
                r.match_prefix
                  ? `<span class="pill mono">${escapeHtml(r.match_prefix)}</span>`
                  : "",
                r.match_port ? `<span class="pill mono">:${escapeHtml(r.match_port)}</span>` : "",
              ].filter(Boolean);
              const xlatParts = [
                poolName
                  ? drillChip("nat_pool", poolName, `pool: ${poolName}`, "pill-ok", dev)
                  : "",
                r.translated_prefix
                  ? `<span class="pill mono">${escapeHtml(r.translated_prefix)}</span>`
                  : "",
                r.translated_port
                  ? `<span class="pill mono">:${escapeHtml(r.translated_port)}</span>`
                  : "",
                r.overload ? pill("overload", "pill-accent") : "",
              ].filter(Boolean);
              const ifVrf = [
                rIface ? drillChip("interface", rIface, rIface, "", dev) : "",
                r.vrf ? vrfCell(r.vrf, dev) : "",
              ].filter(Boolean);
              return (
                `<tr><td class="mono"><strong>${escapeHtml(r.name || `Rule #${idx + 1}`)}</strong></td>` +
                `<td class="mono">${escapeHtml([r.direction, r.kind].filter(Boolean).join(" · ") || "—")}</td>` +
                `<td><div class="sv-chips">${matchParts.join("") || '<span class="muted">—</span>'}</div></td>` +
                `<td><div class="sv-chips">${xlatParts.join("") || '<span class="muted">—</span>'}</div></td>` +
                `<td><div class="sv-chips">${ifVrf.join("") || '<span class="muted">—</span>'}</div></td></tr>`
              );
            })
            .join(""),
          260,
        ) +
        `</div>`;
    }
    const appGroups = objEntries(data.application_groups);
    const appGroupNames = new Set(appGroups.map(([k]) => k));
    if (appGroups.length) {
      html +=
        `<div class="nm-card" data-testid="security-application-groups"><div class="nm-card-title"><span>Application Groups</span><span class="pill pill-purple mono">${appGroups.length}</span></div>` +
        renderTable(
          ["Group Name", "Members"],
          appGroups
            .map(([name, ag]) =>
              drillRow(
                "app_group",
                name,
                dev,
                `<td class="mono"><strong>${escapeHtml(name)}</strong></td>` +
                  `<td>${renderStructuredValue(getProp(ag, "members") || [], { device: dev })}</td>`,
              ),
            )
            .join(""),
          220,
        ) +
        `</div>`;
    }
    const zpols = asRecordArray(data.zone_policies);
    if (zpols.length) {
      html +=
        `<div class="nm-card" data-testid="security-zone-policies"><div class="nm-card-title"><span>Zone Firewall Policies</span><span class="pill pill-warn mono">${zpols.length}</span></div>` +
        renderTable(
          ["Policy", "Zones (Src → Dst)", "Action", "Applications / Profiles", "ACLs / Groups"],
          zpols
            .map((zp, idx) => {
              const act = String(zp.action || "permit").toLowerCase();
              const actCls =
                act.includes("permit") || act.includes("accept") ? "pill-ok" : "pill-err";
              const zones = `${asStringArray(zp.src_zones).join(", ") || "any"} → ${asStringArray(zp.dst_zones).join(", ") || "any"}`;
              const wfProf = str(zp.webfilter_profile);
              const apps = [
                ...asStringArray(zp.applications).map((a) =>
                  appGroupNames.has(a)
                    ? drillChip("app_group", a, a, "pill-purple", dev)
                    : `<span class="pill mono">${escapeHtml(a)}</span>`,
                ),
                wfProf
                  ? drillChip("webfilter_profile", wfProf, `wf: ${wfProf}`, "pill-warn", dev)
                  : "",
              ].filter(Boolean);
              const refs = [
                ...asStringArray(zp.src_object_groups).map((g) =>
                  drillChip("object_group", g, `src:${g}`, "", dev),
                ),
                ...asStringArray(zp.dst_object_groups).map((g) =>
                  drillChip("object_group", g, `dst:${g}`, "", dev),
                ),
                ...asStringArray(zp.match_ipv4_acls).map((a) =>
                  drillChip("ipv4_acl", a, a, "policy-chip-in", dev),
                ),
                ...asStringArray(zp.match_ipv6_acls).map((a) =>
                  drillChip("ipv6_acl", a, a, "policy-chip-in", dev),
                ),
              ];
              return (
                `<tr><td class="mono"><strong>${escapeHtml(zp.name || `Policy #${idx + 1}`)}</strong></td>` +
                `<td class="mono">${escapeHtml(zones)}</td>` +
                `<td><span class="pill ${actCls}">${escapeHtml(act.toUpperCase())}</span>${zp.enabled === false ? ` ${pill("disabled", "pill-err")}` : ""}</td>` +
                `<td><div class="sv-chips">${apps.join("") || '<span class="muted">any</span>'}</div></td>` +
                `<td><div class="sv-chips">${refs.join("") || '<span class="muted">—</span>'}</div></td></tr>`
              );
            })
            .join(""),
          260,
        ) +
        `</div>`;
    }
    const wfEntries = objEntries(data.webfilter_profiles);
    if (wfEntries.length) {
      html +=
        `<div class="nm-card" data-testid="security-webfilter-profiles"><div class="nm-card-title"><span>Webfilter Profiles</span><span class="pill pill-warn mono">${wfEntries.length}</span></div>` +
        renderTable(
          ["Profile", "URL Filter ID", "Entries"],
          wfEntries
            .map(([name, wfRaw]) => {
              const wf = asRecord(wfRaw);
              return drillRow(
                "webfilter_profile",
                name,
                dev,
                `<td class="mono"><strong>${escapeHtml(name)}</strong></td>` +
                  `<td class="mono">${escapeHtml(wf.url_filter_id ?? "—")}</td>` +
                  `<td class="mono">${escapeHtml(asArray(wf.entries).length)} rule(s)</td>`,
              );
            })
            .join(""),
          220,
        ) +
        `</div>`;
    }
    if (data.firewall_sessions && !isEmptyVal(data.firewall_sessions)) {
      html +=
        `<div data-testid="security-firewall-sessions">` +
        renderKvCard(
          "Firewall Sessions",
          kvEntriesFrom(data.firewall_sessions),
          '<span class="pill pill-accent">Stateful</span>',
          dev,
        ) +
        `</div>`;
    }
    html += renderRemainingKeysHtml(data, handled, dev);
    return html || `<div class="nm-empty">No security / ACL / NAT policies modeled.</div>`;
  }

  if (domain === "overlays") {
    const handled = new Set([
      "vxlan_vnis",
      "local_evpn_type2_routes",
      "mpls",
      "srv6",
      "sdwan_overlay",
      "pbr_policies",
    ]);
    let html = "";
    const vnisMap = asRecord(data.vxlan_vnis);
    const vnis = Object.entries(vnisMap).sort(([a], [b]) => Number(a) - Number(b));
    if (vnis.length) {
      html +=
        `<div class="nm-card" data-testid="overlays-vxlan-vnis"><div class="nm-card-title"><span>VXLAN VNIs</span><span class="pill pill-purple mono">${vnis.length}</span></div>` +
        renderTable(
          ["VNI", "Type", "VLAN", "VRF", "Multicast Group", "Source Interface", "Flood Peers"],
          vnis
            .map(([key, vRaw]) => {
              const v = asRecord(vRaw);
              const vniId = String(v.vni ?? key);
              const typePill = v.is_l3
                ? '<span class="pill pill-accent mono">L3</span>'
                : '<span class="pill pill-purple mono">L2</span>';
              const vlanHtml = v.vlan
                ? drillChip("vlan", String(v.vlan), `VLAN ${str(v.vlan)}`, "", dev)
                : '<span class="muted">—</span>';
              const srcIf = str(v.source_interface);
              const srcHtml = srcIf
                ? drillChip("interface", srcIf, srcIf, "", dev)
                : v.vtep_ip
                  ? `<span class="mono">${escapeHtml(v.vtep_ip)}</span>`
                  : '<span class="muted">—</span>';
              const peers =
                Array.isArray(v.flood_vteps) && v.flood_vteps.length
                  ? renderStructuredValue(v.flood_vteps, { device: dev })
                  : '<span class="muted">—</span>';
              return drillRow(
                "vxlan_vni",
                vniId,
                dev,
                `<td class="mono"><strong>${escapeHtml(vniId)}</strong></td><td>${typePill}</td><td>${vlanHtml}</td>` +
                  `<td>${vrfCell(v.vrf, dev)}</td><td class="mono">${escapeHtml(v.multicast_group || "—")}</td><td>${srcHtml}</td><td>${peers}</td>`,
              );
            })
            .join(""),
          280,
        ) +
        `</div>`;
    }
    const evpnRoutes = asRecordArray(data.local_evpn_type2_routes);
    if (evpnRoutes.length) {
      html +=
        `<div class="nm-card" data-testid="overlays-evpn-type2"><div class="nm-card-title"><span>Local EVPN Type-2 Routes</span><span class="pill pill-purple mono">${evpnRoutes.length}</span></div>` +
        renderTable(
          ["MAC", "IP", "VNI", "VLAN", "VRF", "Next-Hop"],
          evpnRoutes
            .map((r) => {
              const vniKey = String(r.vni ?? "");
              const vniDef = asRecordOrNull(vnisMap[vniKey]);
              const vlanHtml = vniDef?.vlan
                ? drillChip("vlan", String(vniDef.vlan), `VLAN ${str(vniDef.vlan)}`, "", dev)
                : '<span class="muted">—</span>';
              const vrfHtml = vrfCell(r.vrf || vniDef?.vrf, dev);
              const nh = [r.vtep_ip, r.origin_node].filter(Boolean).join(" · ") || "—";
              return (
                `<tr><td class="mono">${escapeHtml(r.mac || "—")}</td><td class="mono">${escapeHtml(r.ip || "—")}</td>` +
                `<td>${vniKey ? drillChip("vxlan_vni", vniKey, `VNI ${vniKey}`, "", dev) : '<span class="muted">—</span>'}</td>` +
                `<td>${vlanHtml}</td><td>${vrfHtml}</td><td class="mono">${escapeHtml(nh)}</td></tr>`
              );
            })
            .join(""),
          240,
        ) +
        `</div>`;
    }
    if (isRecord(data.mpls) && !isEmptyVal(data.mpls)) {
      const m = data.mpls;
      const mHandled = new Set([
        "srgb",
        "srlb",
        "maximum_sid_depth",
        "affinity_map",
        "flex_algos",
        "ldp",
        "rsvp_tunnels",
        "sr_policies",
        "static_lsps",
        "explicit_paths",
        "sr_segment_lists",
        "sr_odn_colors",
      ]);
      let mHtml = "";
      const srgb = asRecordOrNull(m.srgb);
      const srlb = asRecordOrNull(m.srlb);
      const srSummary: [string, unknown][] = [
        ["SRGB", srgb ? `${str(srgb.start)}–${str(srgb.end)}` : ""],
        ["SRLB", srlb ? `${str(srlb.start)}–${str(srlb.end)}` : ""],
        ["Max SID Depth", m.maximum_sid_depth ?? ""],
        ["Affinity Map", !isEmptyVal(m.affinity_map) ? m.affinity_map : ""],
        ["Flex Algos", !isEmptyVal(m.flex_algos) ? m.flex_algos : ""],
      ];
      mHtml += renderKvCard(
        "MPLS / SR-MPLS Global",
        srSummary,
        '<span class="pill pill-accent">SR-MPLS</span>',
        dev,
      );
      if (isRecord(m.ldp) && !isEmptyVal(m.ldp)) {
        const ldp = m.ldp;
        const lRange = asRecordOrNull(ldp.label_range);
        mHtml += renderKvCard(
          "MPLS LDP",
          [
            ["Enabled", ldp.enabled],
            ["Router ID", ldp.router_id || ""],
            ["Explicit Null", ldp.explicit_null],
            ["Label Range", lRange ? `${str(lRange.start)}–${str(lRange.end)}` : ""],
            ["IGP Sync Delay (s)", ldp.igp_sync_delay_secs ?? ""],
            ["Interfaces", ldp.interfaces],
            ["Targeted Peers", ldp.targeted_peers],
          ],
          '<span class="pill pill-ok">LDP</span>',
          dev,
        );
      }
      const rsvpTunnels = asRecordArray(m.rsvp_tunnels);
      if (rsvpTunnels.length) {
        mHtml +=
          `<div class="nm-card"><div class="nm-card-title"><span>RSVP-TE Tunnels</span><span class="pill pill-accent mono">${rsvpTunnels.length}</span></div>` +
          renderTable(
            ["Tunnel", "Destination", "Source Interface", "Bandwidth (kbps)", "Flags", "State"],
            rsvpTunnels
              .map((t) => {
                const srcIf = str(t.source_interface);
                const src = srcIf
                  ? drillChip("interface", srcIf, srcIf, "", dev)
                  : '<span class="muted">—</span>';
                const flags =
                  [
                    t.cspf ? pill("CSPF", "pill-ok") : "",
                    t.fast_reroute ? pill("FRR", "pill-accent") : "",
                    t.autoroute_announce ? pill("Autoroute", "pill-purple") : "",
                  ]
                    .filter(Boolean)
                    .join(" ") || '<span class="muted">—</span>';
                return (
                  `<tr><td class="mono"><strong>${escapeHtml(t.name || "—")}</strong></td><td class="mono">${escapeHtml(t.destination || "—")}</td>` +
                  `<td>${src}</td><td class="mono">${escapeHtml(t.bandwidth_kbps ?? "—")}</td><td>${flags}</td>` +
                  `<td>${t.enabled === false ? pill("down", "pill-err") : pill("up", "pill-ok")}</td></tr>`
                );
              })
              .join(""),
            220,
          ) +
          `</div>`;
      }
      const srPolicies = asRecordArray(m.sr_policies);
      if (srPolicies.length) {
        mHtml +=
          `<div class="nm-card"><div class="nm-card-title"><span>SR-TE Policies</span><span class="pill pill-purple mono">${srPolicies.length}</span></div>` +
          renderTable(
            ["Policy", "Color", "Endpoint", "Binding SID", "Candidate Paths", "Autoroute"],
            srPolicies
              .map(
                (sp) =>
                  `<tr><td class="mono"><strong>${escapeHtml(sp.name || "—")}</strong></td><td class="mono">${escapeHtml(sp.color ?? "—")}</td>` +
                  `<td class="mono">${escapeHtml(sp.endpoint || "—")}</td><td class="mono">${escapeHtml(sp.binding_sid ?? "—")}</td>` +
                  `<td class="mono">${escapeHtml(asArray(sp.candidate_paths).length)}</td><td>${sp.autoroute_announce ? pill("yes", "pill-ok") : '<span class="muted">no</span>'}</td></tr>`,
              )
              .join(""),
            220,
          ) +
          `</div>`;
      }
      const mplsExtras: [string, string][] = [
        ["static_lsps", "Static MPLS LSPs"],
        ["explicit_paths", "Explicit Paths"],
        ["sr_segment_lists", "SR Segment Lists"],
        ["sr_odn_colors", "SR ODN Templates"],
      ];
      for (const [k, lbl] of mplsExtras) {
        if (!isEmptyVal(m[k])) mHtml += renderKvCard(lbl, [[k, m[k]]], "", dev);
      }
      mHtml += renderRemainingKeysHtml(m, mHandled, dev);
      if (mHtml) html += `<div data-testid="overlays-mpls">${mHtml}</div>`;
    }
    if (isRecord(data.srv6) && !isEmptyVal(data.srv6)) {
      const s6 = data.srv6;
      const s6Handled = new Set([
        "enabled",
        "encap_source_address",
        "max_srh_sids",
        "formats",
        "locators",
        "static_sids",
        "te_policies",
        "te_segment_lists",
        "odn_colors",
      ]);
      let s6Html = renderKvCard(
        "SRv6 Global",
        [
          ["Enabled", s6.enabled],
          ["Encap Source Address", s6.encap_source_address || ""],
          ["Max SRH SIDs", s6.max_srh_sids ?? ""],
          ["Formats", !isEmptyVal(s6.formats) ? s6.formats : ""],
        ],
        '<span class="pill pill-purple">SRv6</span>',
        dev,
      );
      const locs = objEntries(s6.locators);
      if (locs.length) {
        s6Html +=
          `<div class="nm-card"><div class="nm-card-title"><span>SRv6 Locators</span><span class="pill pill-accent mono">${locs.length}</span></div>` +
          renderTable(
            ["Locator", "Prefix", "Algorithm", "Flags"],
            locs
              .map(([name, locRaw]) => {
                const loc = asRecord(locRaw);
                return (
                  `<tr><td class="mono"><strong>${escapeHtml(name)}</strong></td><td class="mono">${escapeHtml(loc.prefix || "—")}</td>` +
                  `<td class="mono">${escapeHtml(loc.algorithm ?? 0)}</td>` +
                  `<td>${[loc.anycast ? pill("anycast", "pill-accent") : "", loc.psp_usd ? pill("PSP/USD", "pill-ok") : ""].filter(Boolean).join(" ") || '<span class="muted">—</span>'}</td></tr>`
                );
              })
              .join(""),
            200,
          ) +
          `</div>`;
      }
      const sids = asRecordArray(s6.static_sids);
      if (sids.length) {
        s6Html +=
          `<div class="nm-card"><div class="nm-card-title"><span>SRv6 Static SIDs</span><span class="pill pill-accent mono">${sids.length}</span></div>` +
          renderTable(
            ["SID", "Behavior", "VRF", "Egress Interface", "Next-Hop"],
            sids
              .map((sd) => {
                const egr = str(sd.egress_iface);
                return (
                  `<tr><td class="mono"><strong>${escapeHtml(sd.sid || "—")}</strong></td><td class="mono">${escapeHtml(sd.behavior || "—")}</td>` +
                  `<td>${vrfCell(sd.vrf, dev)}</td><td>${egr ? drillChip("interface", egr, egr, "", dev) : '<span class="muted">—</span>'}</td>` +
                  `<td class="mono">${escapeHtml(sd.next_hop || "—")}</td></tr>`
                );
              })
              .join(""),
            200,
          ) +
          `</div>`;
      }
      const tePols = asRecordArray(s6.te_policies);
      if (tePols.length) {
        s6Html +=
          `<div class="nm-card"><div class="nm-card-title"><span>SRv6 TE Policies</span><span class="pill pill-purple mono">${tePols.length}</span></div>` +
          renderTable(
            ["Policy", "Color", "Endpoint", "Locator", "Binding SID", "Paths"],
            tePols
              .map(
                (tp) =>
                  `<tr><td class="mono"><strong>${escapeHtml(tp.name || "—")}</strong></td><td class="mono">${escapeHtml(tp.color ?? "—")}</td>` +
                  `<td class="mono">${escapeHtml(tp.endpoint || "—")}</td><td class="mono">${escapeHtml(tp.locator || "—")}</td>` +
                  `<td class="mono">${escapeHtml(tp.binding_sid || "—")}</td><td class="mono">${escapeHtml(asArray(tp.candidate_paths).length)}</td></tr>`,
              )
              .join(""),
            200,
          ) +
          `</div>`;
      }
      const srv6Extras: [string, string][] = [
        ["te_segment_lists", "SRv6 TE Segment Lists"],
        ["odn_colors", "SRv6 ODN Templates"],
      ];
      for (const [k, lbl] of srv6Extras) {
        if (!isEmptyVal(s6[k])) s6Html += renderKvCard(lbl, [[k, s6[k]]], "", dev);
      }
      s6Html += renderRemainingKeysHtml(s6, s6Handled, dev);
      html += `<div data-testid="overlays-srv6">${s6Html}</div>`;
    }
    if (isRecord(data.sdwan_overlay) && !isEmptyVal(data.sdwan_overlay)) {
      const sd = data.sdwan_overlay;
      const sdHandled = new Set([
        "site_id",
        "system_ip",
        "topology_mode",
        "tunnel_colors",
        "sla_classes",
        "path_policies",
      ]);
      let sdHtml = renderKvCard(
        "SD-WAN Overlay",
        [
          ["Site ID", sd.site_id ?? ""],
          ["System IP", sd.system_ip || ""],
          ["Topology Mode", sd.topology_mode || ""],
          ["Tunnel Colors", !isEmptyVal(sd.tunnel_colors) ? sd.tunnel_colors : ""],
          ["SLA Classes", !isEmptyVal(sd.sla_classes) ? sd.sla_classes : ""],
        ],
        '<span class="pill pill-ok">SD-WAN</span>',
        dev,
      );
      const ppols = asRecordArray(sd.path_policies);
      if (ppols.length) {
        sdHtml +=
          `<div class="nm-card"><div class="nm-card-title"><span>SD-WAN Path Policies</span><span class="pill pill-accent mono">${ppols.length}</span></div>` +
          renderTable(
            ["Policy", "SLA Class", "Match DSCP / Prefix", "Preferred Colors", "Backup Colors"],
            ppols
              .map(
                (pp) =>
                  `<tr><td class="mono"><strong>${escapeHtml(pp.name || "—")}</strong></td><td class="mono">${escapeHtml(pp.sla_class || "—")}</td>` +
                  `<td class="mono">${escapeHtml([pp.match_dscp !== undefined && pp.match_dscp !== null ? `DSCP ${str(pp.match_dscp)}` : "", pp.match_dst_prefix].filter(Boolean).join(" · ") || "any")}</td>` +
                  `<td>${renderStructuredValue(pp.preferred_colors || [], { device: dev })}</td>` +
                  `<td>${renderStructuredValue(pp.backup_colors || [], { device: dev })}</td></tr>`,
              )
              .join(""),
            220,
          ) +
          `</div>`;
      }
      sdHtml += renderRemainingKeysHtml(sd, sdHandled, dev);
      html += `<div data-testid="overlays-sdwan">${sdHtml}</div>`;
    }
    const pbrEntries = objEntries(data.pbr_policies);
    if (pbrEntries.length) {
      const v6AclSet = new Set(objKeys(getRec(neutral, "security").ipv6_acls));
      const pbrAclChip = (a: string): string =>
        drillChip(v6AclSet.has(a) ? "ipv6_acl" : "ipv4_acl", a, a, "policy-chip-in", dev);
      html +=
        `<div class="nm-card" data-testid="overlays-pbr-policies"><div class="nm-card-title"><span>Policy-Based Routing (PBR) Policies</span><span class="pill pill-ok mono">${pbrEntries.length}</span></div>` +
        renderTable(
          ["Policy Name", "Rules", "Matchers", "Forwarding Targets / Actions"],
          pbrEntries
            .map(([name, polRaw]) => {
              const entries = asRecordArray(getProp(polRaw, "entries"));
              const aclNames = [
                ...new Set(
                  entries
                    .flatMap((e) => [str(e.match_acl), ...asStringArray(e.match_acls)])
                    .filter(Boolean),
                ),
              ];
              const plNames = [
                ...new Set(
                  entries.flatMap((e) => asStringArray(e.match_prefix_lists)).filter(Boolean),
                ),
              ];
              const matchChips = [
                ...aclNames.map(pbrAclChip),
                ...plNames.map((pl) =>
                  drillChip("prefix_list", pl, `pl:${pl}`, "policy-chip-route", dev),
                ),
              ];
              const actions = entries
                .map((e) => {
                  if (e.bypass) return pill("BYPASS", "pill-warn");
                  if (e.drop) return pill("DROP", "pill-err");
                  const nhRaw = asRecordArray(e.next_hops);
                  const nhList: JsonObj[] = nhRaw.length
                    ? nhRaw
                    : e.set_next_hop
                      ? [{ address: e.set_next_hop }]
                      : [];
                  const nhPills = nhList.map((nh) => {
                    const lbl = `${e.default_next_hop ? "def-nh" : "nh"}:${str(nh.address)}${nh.track_id !== null && nh.track_id !== undefined ? ` (track ${str(nh.track_id)})` : ""}${nh.vrf ? `@${str(nh.vrf)}` : ""}`;
                    return `<span class="pill mono">${escapeHtml(lbl)}</span>`;
                  });
                  const setIf = str(e.set_interface);
                  const setVrf = str(e.set_next_vrf);
                  const parts = [
                    ...nhPills,
                    setIf ? drillChip("interface", setIf, `if:${setIf}`, "", dev) : "",
                    setVrf ? drillChip("vrf", setVrf, `vrf:${setVrf}`, "", dev) : "",
                  ].filter(Boolean);
                  return parts.join("");
                })
                .filter(Boolean);
              return drillRow(
                "pbr_policy",
                name,
                dev,
                `<td class="mono"><strong>${escapeHtml(name)}</strong></td><td class="mono">${entries.length}</td>` +
                  `<td><div class="sv-chips">${matchChips.join("") || '<span class="muted">inline / any</span>'}</div></td>` +
                  `<td><div class="sv-chips">${actions.join("") || '<span class="muted">—</span>'}</div></td>`,
              );
            })
            .join(""),
          240,
        ) +
        `</div>`;
    }
    html += renderRemainingKeysHtml(data, handled, dev);
    return html || `<div class="nm-empty">No overlays / MPLS / SRv6 entries modeled.</div>`;
  }

  if (domain === "services") {
    const handled = new Set([
      "virtual_servers",
      "lb_pools",
      "qos_policy_maps",
      "qos_class_maps",
      "nac_global_enabled",
      "nac_user_roles",
    ]);
    let html = "";
    const vips = objEntries(data.virtual_servers);
    if (vips.length) {
      html +=
        `<div class="nm-card" data-testid="services-virtual-servers"><div class="nm-card-title"><span>Virtual Servers (VIPs)</span><span class="pill pill-accent mono">${vips.length}</span></div>` +
        renderTable(
          ["Name", "VIP:Port", "Protocol", "Pool", "VRF", "SNAT / ACL", "Status"],
          vips
            .map(([name, vsRaw]) => {
              const vs = asRecord(vsRaw);
              const vipPort = vs.vip
                ? `${str(vs.vip)}${vs.vip_port ? `:${str(vs.vip_port)}` : ""}`
                : "—";
              const poolName = str(vs.pool_name);
              const poolHtml = poolName
                ? drillChip("lb_pool", poolName, poolName, "pill-ok", dev)
                : '<span class="muted">—</span>';
              const sfAcl = str(vs.source_filter_acl);
              const extras = [
                vs.snat ? pill(`SNAT: ${str(vs.snat)}`, "mono") : "",
                sfAcl ? drillChip("ipv4_acl", sfAcl, `acl: ${sfAcl}`, "policy-chip-in", dev) : "",
              ].filter(Boolean);
              return drillRow(
                "virtual_server",
                name,
                dev,
                `<td class="mono"><strong>${escapeHtml(name)}</strong></td><td class="mono">${escapeHtml(vipPort)}</td>` +
                  `<td class="mono">${escapeHtml(formatIpProto(vs.protocol))}</td><td>${poolHtml}</td>` +
                  `<td>${vrfCell(vs.vrf, dev)}</td><td><div class="sv-chips">${extras.join("") || '<span class="muted">—</span>'}</div></td>` +
                  `<td>${vs.enabled === false ? pill("disabled", "pill-err") : pill("enabled", "pill-ok")}</td>`,
              );
            })
            .join(""),
          260,
        ) +
        `</div>`;
    }
    const pools = objEntries(data.lb_pools);
    if (pools.length) {
      html +=
        `<div class="nm-card" data-testid="services-lb-pools"><div class="nm-card-title"><span>Load Balancer Pools</span><span class="pill pill-ok mono">${pools.length}</span></div>` +
        renderTable(
          ["Pool Name", "Algorithm", "Health Monitor", "Members"],
          pools
            .map(([name, pRaw]) => {
              const p = asRecord(pRaw);
              const mems = asRecordArray(p.members).map(
                (m) =>
                  `<span class="pill${m.enabled === false ? " pill-err" : ""} mono">${escapeHtml(m.address || "?")}${m.port ? `:${escapeHtml(m.port)}` : ""}</span>`,
              );
              return drillRow(
                "lb_pool",
                name,
                dev,
                `<td class="mono"><strong>${escapeHtml(name)}</strong></td><td class="mono">${escapeHtml(p.algorithm || "—")}</td>` +
                  `<td class="mono">${escapeHtml(p.health_monitor || "—")}</td>` +
                  `<td><div class="sv-chips">${mems.join("") || '<span class="muted">none</span>'}</div></td>`,
              );
            })
            .join(""),
          240,
        ) +
        `</div>`;
    }
    const qPols = objEntries(data.qos_policy_maps);
    if (qPols.length) {
      html +=
        `<div class="nm-card" data-testid="services-qos-policy-maps"><div class="nm-card-title"><span>QoS Policy-Maps</span><span class="pill pill-warn mono">${qPols.length}</span></div>` +
        renderTable(
          ["Policy-Map", "Class-Maps", "Actions Summary"],
          qPols
            .map(([name, pmRaw]) => {
              const classes = asRecordArray(getProp(pmRaw, "classes"));
              const clsChips = classes.map((c) => {
                const cn = str(c.class_name);
                return drillChip("qos_class_map", cn, cn, "policy-chip-qos", dev);
              });
              const acts = classes
                .map((c) => formatQosActions(c, dev))
                .filter((x) => !x.includes("muted"));
              return drillRow(
                "qos_policy_map",
                name,
                dev,
                `<td class="mono"><strong>${escapeHtml(name)}</strong></td>` +
                  `<td><div class="sv-chips">${clsChips.join("") || '<span class="muted">—</span>'}</div></td>` +
                  `<td>${acts[0] || '<span class="muted">—</span>'}${acts.length > 1 ? ` <span class="muted" style="font-size:11px;">(+${acts.length - 1} more)</span>` : ""}</td>`,
              );
            })
            .join(""),
          260,
        ) +
        `</div>`;
    }
    const qCls = objEntries(data.qos_class_maps);
    if (qCls.length) {
      html +=
        `<div class="nm-card" data-testid="services-qos-class-maps"><div class="nm-card-title"><span>QoS Class-Maps</span><span class="pill pill-warn mono">${qCls.length}</span></div>` +
        renderTable(
          ["Class-Map", "Match Mode", "Type", "Clauses"],
          qCls
            .map(([name, cmRaw]) => {
              const cm = asRecord(cmRaw);
              const clauses = asArray(cm.clauses)
                .slice(0, 6)
                .map((cl) => formatQosClause(cl, dev));
              return drillRow(
                "qos_class_map",
                name,
                dev,
                `<td class="mono"><strong>${escapeHtml(name)}</strong></td><td class="mono">${escapeHtml(cm.match_mode || "—")}</td>` +
                  `<td class="mono">${escapeHtml(cm.class_type || "—")}</td>` +
                  `<td><div class="sv-chips">${clauses.join("") || '<span class="muted">—</span>'}</div></td>`,
              );
            })
            .join(""),
          240,
        ) +
        `</div>`;
    }
    const nacRoles = objEntries(data.nac_user_roles);
    const nacIfaces = collectNacInterfaces(neutral);
    if (data.nac_global_enabled !== undefined || nacRoles.length || nacIfaces.length) {
      const nacStatusBadge = data.nac_global_enabled
        ? '<span class="pill pill-ok">NAC Global: Enabled</span>'
        : '<span class="pill">NAC Global: Disabled</span>';
      const nacIfaceBadge = nacIfaces.length
        ? ` <span class="pill pill-accent mono">${nacIfaces.length} NAC interface${nacIfaces.length === 1 ? "" : "s"}</span>`
        : "";
      const rolesTbl = nacRoles.length
        ? renderTable(
            ["Role Name", "VLAN", "Policy", "Reauth (s)", "Cached Reauth (s)"],
            nacRoles
              .map(([name, nrRaw]) => {
                const nr = asRecord(nrRaw);
                return drillRow(
                  "nac_user_role",
                  name,
                  dev,
                  `<td class="mono"><strong>${escapeHtml(name)}</strong></td>` +
                    `<td>${nr.vlan_id ? drillChip("vlan", String(nr.vlan_id), `VLAN ${str(nr.vlan_id)}`, "", dev) : '<span class="muted">—</span>'}</td>` +
                    `<td class="mono">${escapeHtml(nr.policy || "—")}</td>` +
                    `<td class="mono">${escapeHtml(nr.reauth_period_secs ?? "—")}</td>` +
                    `<td class="mono">${escapeHtml(nr.cached_reauth_period_secs ?? "—")}</td>`,
                );
              })
              .join(""),
            220,
          )
        : '<div class="muted" style="font-size:12px;">No NAC user roles defined.</div>';
      const ifacesHtml = nacIfaces.length
        ? `<div data-testid="services-nac-interfaces" style="margin-top:10px;"><div class="muted" style="font-size:11.5px;font-weight:600;margin-bottom:4px;">NAC-Enabled Interfaces (${nacIfaces.length})</div><div class="sv-chips">${nacIfaces
            .map(([ifName, nacPol]) =>
              drillChip("interface", ifName, `${ifName} (${nacModeSummaryLabel(nacPol)})`, "", dev),
            )
            .join("")}</div></div>`
        : "";
      html += `<div class="nm-card" data-testid="services-nac"><div class="nm-card-title"><span>Network Access Control (NAC / 802.1X)</span><span>${nacStatusBadge}${nacIfaceBadge}</span></div>${rolesTbl}${ifacesHtml}</div>`;
    }
    html += renderRemainingKeysHtml(data, handled, dev);
    return html || `<div class="nm-empty">No services / VIP LB / QoS entries modeled.</div>`;
  }

  if (domain === "management") {
    const handled = new Set([
      "identity",
      "time_and_naming",
      "aaa",
      "access",
      "observability",
      "copp",
      "pki",
    ]);
    let html = "";
    if (data.identity && !isEmptyVal(data.identity)) {
      html +=
        `<div data-testid="mgmt-identity">` +
        renderKvCard(
          "Identity & Banners",
          kvEntriesFrom(data.identity),
          '<span class="pill pill-accent">Identity</span>',
          dev,
        ) +
        `</div>`;
    }
    if (isRecord(data.time_and_naming) && !isEmptyVal(data.time_and_naming)) {
      const tn = data.time_and_naming;
      let tnHtml = "";
      const ntpServers = asRecordArray(tn.ntp_servers);
      if (ntpServers.length) {
        tnHtml +=
          `<div class="nm-card"><div class="nm-card-title"><span>NTP Servers</span><span class="pill pill-accent mono">${ntpServers.length}</span></div>` +
          renderTable(
            ["Address", "VRF", "Source Interface", "Prefer", "Key ID"],
            ntpServers
              .map((s) => {
                const srcIf = str(s.source_iface);
                return (
                  `<tr><td class="mono"><strong>${escapeHtml(s.address || "—")}</strong></td><td>${vrfCell(s.vrf, dev)}</td>` +
                  `<td>${srcIf ? drillChip("interface", srcIf, srcIf, "", dev) : '<span class="muted">—</span>'}</td>` +
                  `<td>${s.prefer ? pill("prefer", "pill-ok") : '<span class="muted">—</span>'}</td><td class="mono">${escapeHtml(s.key_id ?? "—")}</td></tr>`
                );
              })
              .join(""),
            200,
          ) +
          `</div>`;
      }
      const ntpKeys = objKeys(tn.ntp_keys);
      const ntpMeta: [string, unknown][] = [
        ["NTP Source Interface", tn.ntp_source_iface || ""],
        ["NTP Keys", ntpKeys.length ? ntpKeys.map((k) => `${k}: <REDACTED>`).join(", ") : ""],
        ["NTP Block Syntax", tn.ntp_block_syntax],
      ];
      tnHtml += renderKvCard("NTP Settings", ntpMeta, "", dev);
      const dnsServers = asRecordArray(tn.dns_servers);
      if (dnsServers.length) {
        tnHtml +=
          `<div class="nm-card"><div class="nm-card-title"><span>DNS Servers</span><span class="pill pill-accent mono">${dnsServers.length}</span></div>` +
          renderTable(
            ["Address", "VRF", "Source Interface"],
            dnsServers
              .map((s) => {
                const srcIf = str(s.source_iface);
                return (
                  `<tr><td class="mono"><strong>${escapeHtml(s.address || "—")}</strong></td><td>${vrfCell(s.vrf, dev)}</td>` +
                  `<td>${srcIf ? drillChip("interface", srcIf, srcIf, "", dev) : '<span class="muted">—</span>'}</td></tr>`
                );
              })
              .join(""),
            200,
          ) +
          `</div>`;
      }
      tnHtml += renderRemainingKeysHtml(
        tn,
        new Set(["ntp_servers", "ntp_keys", "ntp_source_iface", "dns_servers", "ntp_block_syntax"]),
        dev,
      );
      html += `<div data-testid="mgmt-time-naming">${tnHtml}</div>`;
    }
    if (isRecord(data.aaa) && !isEmptyVal(data.aaa)) {
      const aaa = data.aaa;
      let aaaHtml = "";
      const users = objEntries(aaa.local_users);
      if (users.length) {
        aaaHtml +=
          `<div class="nm-card"><div class="nm-card-title"><span>Local Users</span><span class="pill pill-accent mono">${users.length}</span></div>` +
          renderTable(
            ["Username", "Role", "Privilege", "Credential", "SSH Keys"],
            users
              .map(([uname, uRaw]) => {
                const u = asRecord(uRaw);
                return (
                  `<tr><td class="mono"><strong>${escapeHtml(u.username || uname)}</strong></td><td class="mono">${escapeHtml(u.role || "—")}</td>` +
                  `<td class="mono">${escapeHtml(u.privilege ?? "—")}</td>` +
                  `<td>${u.secret ? '<span class="secret-badge">🔒 REDACTED</span>' : '<span class="muted">—</span>'}</td>` +
                  `<td class="mono">${escapeHtml(asArray(u.ssh_keys).length)}</td></tr>`
                );
              })
              .join(""),
            220,
          ) +
          `</div>`;
      }
      const sgs = objEntries(aaa.server_groups);
      if (sgs.length) {
        aaaHtml +=
          `<div class="nm-card"><div class="nm-card-title"><span>AAA Server Groups</span><span class="pill pill-purple mono">${sgs.length}</span></div>` +
          renderTable(
            ["Group Name", "Protocol", "VRF", "Source Interface", "Servers"],
            sgs
              .map(([gname, gRaw]) => {
                const g = asRecord(gRaw);
                const srcIf = str(g.source_iface);
                return drillRow(
                  "aaa_server_group",
                  gname,
                  dev,
                  `<td class="mono"><strong>${escapeHtml(gname)}</strong></td><td class="mono">${escapeHtml(g.protocol || "—")}</td>` +
                    `<td>${vrfCell(g.vrf, dev)}</td><td>${srcIf ? drillChip("interface", srcIf, srcIf, "", dev) : '<span class="muted">—</span>'}</td>` +
                    `<td class="mono">${escapeHtml(asArray(g.servers).length)}</td>`,
                );
              })
              .join(""),
            200,
          ) +
          `</div>`;
      }
      aaaHtml += renderKvCard(
        "AAA Method Lists & Global Settings",
        [
          ["Login Lists", aaa.login_lists],
          ["Enable Lists", aaa.enable_lists],
          ["Authorization Lists", aaa.authorization_lists],
          ["Accounting Lists", aaa.accounting_lists],
          ["TACACS Timeout (s)", aaa.tacacs_timeout_secs ?? ""],
          ["TACACS Deadtime (m)", aaa.tacacs_deadtime_mins ?? ""],
          ["TACACS Global Key", aaa.tacacs_global_key ? "<REDACTED>" : ""],
          ["RADIUS Timeout (s)", aaa.radius_timeout_secs ?? ""],
          ["RADIUS Deadtime (m)", aaa.radius_deadtime_mins ?? ""],
          ["Password Policy", aaa.password_policy || ""],
        ],
        "",
        dev,
      );
      aaaHtml += renderRemainingKeysHtml(
        aaa,
        new Set([
          "local_users",
          "server_groups",
          "login_lists",
          "enable_lists",
          "authorization_lists",
          "accounting_lists",
          "tacacs_timeout_secs",
          "tacacs_deadtime_mins",
          "tacacs_global_key",
          "tacacs_global_key_type",
          "radius_timeout_secs",
          "radius_deadtime_mins",
          "password_policy",
        ]),
        dev,
      );
      html += `<div data-testid="mgmt-aaa">${aaaHtml}</div>`;
    }
    if (isRecord(data.access) && !isEmptyVal(data.access)) {
      const acc = data.access;
      let accHtml = "";
      if (acc.ssh && !isEmptyVal(acc.ssh))
        accHtml += renderKvCard(
          "SSH Service",
          kvEntriesFrom(acc.ssh),
          '<span class="pill pill-ok">SSH</span>',
          dev,
        );
      const apis = asRecordArray(acc.apis);
      if (apis.length) {
        accHtml +=
          `<div class="nm-card"><div class="nm-card-title"><span>Management APIs (HTTP / HTTPS / eAPI / RESTCONF / NETCONF)</span><span class="pill pill-accent mono">${apis.length}</span></div>` +
          renderTable(
            ["API", "State", "Port", "VRF", "TLS Profile", "ACL"],
            apis
              .map((a) => {
                const aAcl = str(a.acl);
                return (
                  `<tr><td class="mono"><strong>${escapeHtml(a.kind || "—")}</strong></td>` +
                  `<td>${a.enabled === false ? pill("disabled", "pill-err") : pill("enabled", "pill-ok")}</td>` +
                  `<td class="mono">${escapeHtml(a.port ?? "—")}</td><td>${vrfCell(a.vrf, dev)}</td>` +
                  `<td class="mono">${escapeHtml(a.tls_profile || "—")}</td>` +
                  `<td>${aAcl ? drillChip("ipv4_acl", aAcl, aAcl, "policy-chip-in", dev) : '<span class="muted">—</span>'}</td></tr>`
                );
              })
              .join(""),
            200,
          ) +
          `</div>`;
      }
      const lines: JsonObj[] = [
        ...asRecordArray(acc.vty_lines),
        ...(isRecord(acc.console) ? [acc.console] : []),
      ];
      if (lines.length) {
        accHtml +=
          `<div class="nm-card"><div class="nm-card-title"><span>VTY & Console Lines</span><span class="pill mono">${lines.length}</span></div>` +
          renderTable(
            ["Line", "Transport In", "ACL In (v4/v6)", "VRF", "Login Auth", "Exec Timeout (s)"],
            lines
              .map((l) => {
                const v4 = str(l.acl_in_v4);
                const v6 = str(l.acl_in_v6);
                const acls = [
                  v4 ? drillChip("ipv4_acl", v4, v4, "policy-chip-in", dev) : "",
                  v6 ? drillChip("ipv6_acl", v6, v6, "policy-chip-in", dev) : "",
                ].filter(Boolean);
                return (
                  `<tr><td class="mono"><strong>${escapeHtml(l.name || "console")}</strong></td>` +
                  `<td>${renderStructuredValue(l.transport_input || [], { device: dev })}</td>` +
                  `<td><div class="sv-chips">${acls.join("") || '<span class="muted">—</span>'}</div></td>` +
                  `<td>${vrfCell(l.vrf, dev)}</td><td class="mono">${escapeHtml(l.login_authentication || "—")}</td>` +
                  `<td class="mono">${escapeHtml(l.exec_timeout_secs ?? "—")}</td></tr>`
                );
              })
              .join(""),
            200,
          ) +
          `</div>`;
      }
      accHtml += renderKvCard(
        "Legacy Access Modes",
        [
          ["Telnet Listen Mode", acc.telnet_listen_mode || ""],
          ["Web Listen Mode", acc.web_listen_mode || ""],
          ["Web SSL", acc.web_ssl],
        ],
        "",
        dev,
      );
      accHtml += renderRemainingKeysHtml(
        acc,
        new Set([
          "ssh",
          "apis",
          "vty_lines",
          "console",
          "telnet_listen_mode",
          "web_listen_mode",
          "web_ssl",
        ]),
        dev,
      );
      html += `<div data-testid="mgmt-access">${accHtml}</div>`;
    }
    if (isRecord(data.observability) && !isEmptyVal(data.observability)) {
      const obs = data.observability;
      let obsHtml = "";
      const syslogs = asRecordArray(obs.syslog_hosts);
      if (syslogs.length || obs.syslog_buffer_bytes || obs.syslog_source_iface) {
        obsHtml +=
          `<div class="nm-card"><div class="nm-card-title"><span>Syslog</span><span class="pill pill-accent mono">${syslogs.length} host(s)</span></div>` +
          kvGrid(
            [
              ["Buffer Bytes", obs.syslog_buffer_bytes ?? ""],
              ["Source Interface", obs.syslog_source_iface || ""],
            ],
            "margin-bottom:6px;",
            dev,
          ) +
          (syslogs.length
            ? renderTable(
                ["Host", "VRF", "Transport / Port", "Facility / Severity", "Source Interface"],
                syslogs
                  .map((s) => {
                    const srcIf = str(s.source_iface);
                    return (
                      `<tr><td class="mono"><strong>${escapeHtml(s.host || "—")}</strong></td><td>${vrfCell(s.vrf, dev)}</td>` +
                      `<td class="mono">${escapeHtml([s.transport, s.port].filter(Boolean).join(":") || "—")}</td>` +
                      `<td class="mono">${escapeHtml([s.facility, s.min_severity].filter(Boolean).join(" / ") || "—")}</td>` +
                      `<td>${srcIf ? drillChip("interface", srcIf, srcIf, "", dev) : '<span class="muted">—</span>'}</td></tr>`
                    );
                  })
                  .join(""),
                200,
              )
            : "") +
          `</div>`;
      }
      if (isRecord(obs.snmp) && !isEmptyVal(obs.snmp)) {
        const snmp = obs.snmp;
        const comms = asRecordArray(snmp.communities).map((c) => {
          const cAcl = str(c.acl);
          return `<span class="secret-badge">🔒 REDACTED</span>${c.access ? ` <span class="pill mono">${escapeHtml(c.access)}</span>` : ""}${cAcl ? ` ${drillChip("ipv4_acl", cAcl, cAcl, "policy-chip-in", dev)}` : ""}`;
        });
        const v3u = asRecordArray(snmp.v3_users).map(
          (u) =>
            `<span class="pill mono">${escapeHtml(u.username || u.name || "user")}</span> <span class="secret-badge">🔒 REDACTED</span>`,
        );
        obsHtml +=
          `<div class="nm-card"><div class="nm-card-title"><span>SNMP</span><span class="secret-badge">🔒 Redacted</span></div>` +
          kvGrid(
            [
              ["Contact", snmp.contact || ""],
              ["Location", snmp.location || ""],
              ["VRF", snmp.vrf || ""],
              ["Source Interface", snmp.source_iface || ""],
              ["v3 Enabled", snmp.v3_enabled],
              ["v3 Only", snmp.v3_only],
              ["Engine ID", snmp.engine_id || ""],
              ["Trap Hosts", snmp.trap_hosts],
              ["v3 Groups", snmp.v3_groups],
              ["v3 Views", snmp.v3_views],
            ],
            "",
            dev,
          ) +
          (comms.length
            ? `<div style="margin-top:6px;"><span class="kv-key">Communities:</span> <div class="sv-chips" style="margin-top:3px;">${comms.join(" ")}</div></div>`
            : "") +
          (v3u.length
            ? `<div style="margin-top:6px;"><span class="kv-key">SNMPv3 Users:</span> <div class="sv-chips" style="margin-top:3px;">${v3u.join(" ")}</div></div>`
            : "") +
          `</div>`;
      }
      const flows = asRecordArray(obs.flow_exporters);
      if (flows.length) {
        obsHtml +=
          `<div class="nm-card"><div class="nm-card-title"><span>Flow Exporters (sFlow / NetFlow / IPFIX)</span><span class="pill pill-purple mono">${flows.length}</span></div>` +
          renderTable(
            ["Name", "Protocol", "Destination:Port", "VRF", "Source Interface", "Sampling Rate"],
            flows
              .map((f) => {
                const srcIf = str(f.source_iface);
                return (
                  `<tr><td class="mono"><strong>${escapeHtml(f.name || "—")}</strong></td><td><span class="pill mono">${escapeHtml(f.protocol || "—")}</span></td>` +
                  `<td class="mono">${escapeHtml(`${str(f.destination, "—")}${f.port ? `:${str(f.port)}` : ""}`)}</td><td>${vrfCell(f.vrf, dev)}</td>` +
                  `<td>${srcIf ? drillChip("interface", srcIf, srcIf, "", dev) : '<span class="muted">—</span>'}</td>` +
                  `<td class="mono">${escapeHtml(f.sampling_rate ? `1:${str(f.sampling_rate)}` : "—")}</td></tr>`
                );
              })
              .join(""),
            200,
          ) +
          `</div>`;
      }
      if (
        !(
          isEmptyVal(obs.telemetry_subscriptions) &&
          isEmptyVal(obs.telemetry_sensor_groups) &&
          isEmptyVal(obs.telemetry_destination_groups)
        )
      ) {
        obsHtml += renderKvCard(
          "gNMI / Streaming Telemetry",
          [
            ["Subscriptions", obs.telemetry_subscriptions],
            ["Sensor Groups", obs.telemetry_sensor_groups],
            ["Destination Groups", obs.telemetry_destination_groups],
          ],
          '<span class="pill pill-accent">gNMI</span>',
          dev,
        );
      }
      obsHtml += renderRemainingKeysHtml(
        obs,
        new Set([
          "syslog_hosts",
          "syslog_buffer_bytes",
          "syslog_source_iface",
          "snmp",
          "flow_exporters",
          "telemetry_subscriptions",
          "telemetry_sensor_groups",
          "telemetry_destination_groups",
        ]),
        dev,
      );
      html += `<div data-testid="mgmt-observability">${obsHtml}</div>`;
    }
    if (data.copp && !isEmptyVal(data.copp)) {
      html +=
        `<div data-testid="mgmt-copp">` +
        renderKvCard(
          "Control Plane Policing (CoPP)",
          kvEntriesFrom(data.copp),
          '<span class="pill pill-warn">CoPP</span>',
          dev,
        ) +
        `</div>`;
    }
    if (isRecord(data.pki) && !isEmptyVal(data.pki)) {
      const pki = data.pki;
      let pkiHtml = renderKvCard(
        "PKI & TLS Profiles",
        [
          ["Trustpoints", pki.trustpoints],
          ["SSL/TLS Profiles", pki.ssl_profiles],
          ["Applications", pki.applications],
        ],
        '<span class="pill pill-purple">PKI</span>',
        dev,
      );
      pkiHtml += renderRemainingKeysHtml(
        pki,
        new Set(["trustpoints", "ssl_profiles", "applications"]),
        dev,
      );
      html += `<div data-testid="mgmt-pki">${pkiHtml}</div>`;
    }
    if (hasSecrets) html += renderSecretsInventoryHtml(neutral);
    html += renderRemainingKeysHtml(data, handled, dev);
    return html || `<div class="nm-empty">No management plane entries modeled.</div>`;
  }

  const cards = Object.entries(data)
    .map(([k, v]) => {
      if (isEmptyVal(v)) return "";
      const subEntries: [string, unknown][] = isRecord(v)
        ? Object.entries(v).map(([sk, sv]) => [sk.replace(/_/g, " "), sv])
        : [[k.replace(/_/g, " "), v]];
      return renderKvCard(k.replace(/_/g, " ").toUpperCase(), subEntries, "", dev);
    })
    .filter(Boolean)
    .join("");
  return cards || `<div class="nm-empty">No ${escapeHtml(domain)} entries modeled.</div>`;
};
