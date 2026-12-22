import { describe, expect, test } from "bun:test";
import {
  buildInferredWorkbenchUrl,
  INFERRED_CATEGORIES,
  INFERRED_SUB_TABS,
  renderInferredTableHtml,
  selectInferredColumns,
} from "../src/flow/inferred_state";
import { SUB_TABS as RIB_SUB_TABS, renderRibTableHtml } from "../src/flow/rib_fib";

describe("Device View lazy Inferred State & expanded RIB/FIB helpers", () => {
  test("selectInferredColumns prioritizes ARP/ND fields and hides redundant node column", () => {
    const cols = selectInferredColumns(
      "inferred_arp_nd",
      [
        {
          node: "r1",
          vrf: "default",
          interface: "GigabitEthernet0/0",
          ip: "10.0.12.2",
          family: "ipv4_arp",
          mac: "",
          peer_node: "r2",
          peer_interface: "GigabitEthernet0/0",
          source: "inferred_l3_neighbor",
          proxy_arp: false,
        },
      ],
      [
        "node",
        "vrf",
        "interface",
        "ip",
        "family",
        "mac",
        "peer_node",
        "peer_interface",
        "source",
        "proxy_arp",
      ],
    );
    expect(cols).not.toContain("node");
    expect(cols.slice(0, 5)).toEqual(["vrf", "interface", "ip", "family", "source"]);
  });

  test("renderInferredTableHtml filters by VRF and text search and styles status pills", () => {
    const data = {
      row_count: 2,
      rows: [
        {
          node: "r1",
          vrf: "default",
          interface: "Ethernet1",
          ip: "10.0.12.2",
          family: "ipv4_arp",
          source: "inferred_l3_neighbor",
          peer_node: "r2",
          proxy_arp: false,
        },
        {
          node: "r1",
          vrf: "CORP",
          interface: "Vlan10",
          ip: "10.10.10.1",
          family: "ipv4_arp",
          source: "static_arp",
          mac: "00:11:22:33:44:55",
          proxy_arp: true,
        },
      ],
    };
    const res = renderInferredTableHtml("inferred_arp_nd", data, {
      vrfFilter: "CORP",
      filterText: "00:11:22",
    });
    expect(res.shown).toBe(1);
    expect(res.total).toBe(2);
    expect(res.html).toContain('data-testid="inferred-state-table"');
    expect(res.html).toContain("pill pill-ok mono");
    expect(res.html).toContain("10.10.10.1");
    expect(res.html).not.toContain("10.0.12.2");
  });

  test("renderInferredTableHtml highlights adjacency obstructions and VXLAN underlay failures", () => {
    const obs = renderInferredTableHtml(
      "adjacency_obstructions",
      {
        row_count: 1,
        rows: [
          {
            protocol: "bgp",
            node: "leaf1",
            vrf: "default",
            interface: "Loopback0",
            peer: "spine1",
            obstruction_kind: "ACL_DENIED",
            reason: "Inbound ACL BLOCK_BGP denies TCP/179",
          },
        ],
      },
      {},
    );
    expect(obs.shown).toBe(1);
    expect(obs.html).toContain("pill pill-err mono");
    expect(obs.html).toContain("ACL_DENIED");

    const vxlan = renderInferredTableHtml(
      "vxlan_underlay_reachability",
      {
        row_count: 1,
        rows: [
          {
            vni: 10010,
            src_node: "leaf1",
            dst_node: "leaf2",
            src_vtep: "10.255.0.1",
            dst_vtep: "10.255.0.2",
            reachable: false,
            mtu_ok: false,
            required_outer_mtu: 1550,
            encap_overhead_bytes: 50,
          },
        ],
      },
      {},
    );
    expect(vxlan.shown).toBe(1);
    expect(vxlan.html).toContain("leaf1");
    expect(vxlan.html).toContain("pill pill-err mono");
  });

  test("expanded RIB / FIB sub-tabs cover MPLS TE, SRv6, Multicast MFIB, and VRF leaks", () => {
    const slugs = RIB_SUB_TABS.map(([s]) => s);
    expect(slugs).toContain("mpls_te_tunnels");
    expect(slugs).toContain("ti_lfa_backups");
    expect(slugs).toContain("srv6_sid_table");
    expect(slugs).toContain("srv6_locators");
    expect(slugs).toContain("srv6_te_policies");
    expect(slugs).toContain("srv6_ti_lfa_backups");
    expect(slugs).toContain("multicast_mfib");
    expect(slugs).toContain("multicast_rp_status");
    expect(slugs).toContain("mvpn_pmsi_status");
    expect(slugs).toContain("evpn_multicast_smet");
    expect(slugs).toContain("vrf_leaks");

    const leakRes = renderRibTableHtml(
      "vrf_leaks",
      {
        row_count: 2,
        rows: [
          {
            node: "r1",
            source_vrf: "CORP",
            target_vrf: "SHARED",
            prefix: "10.50.0.0/16",
            mechanism: "ImportRouteTarget",
          },
          {
            node: "r1",
            source_vrf: "GUEST",
            target_vrf: "DMZ",
            prefix: "192.168.1.0/24",
            mechanism: "StaticLeak",
          },
        ],
      },
      { vrfFilter: "SHARED" },
    );
    expect(leakRes.shown).toBe(1);
    expect(leakRes.html).toContain("10.50.0.0/16");
    expect(leakRes.html).not.toContain("192.168.1.0/24");
  });

  test("inferred categories cover all sub-tabs and Workbench URL builder encodes parameters", () => {
    const catSet = new Set(INFERRED_CATEGORIES.map(([c]) => c));
    for (const tab of INFERRED_SUB_TABS) {
      expect(catSet.has(tab.category)).toBe(true);
    }
    expect(buildInferredWorkbenchUrl("repo:dc1", "leaf1", "inferred_arp_nd", "CORP")).toBe(
      "/?snapshot=repo%3Adc1&tab=workbench&question=inferred_arp_nd&nodes=leaf1&vrf=CORP",
    );
  });
});
