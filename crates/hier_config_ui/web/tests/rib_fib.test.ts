import { describe, expect, test } from "bun:test";
import {
  buildRibWorkbenchUrl,
  buildTraceFromDeviceUrl,
  renderLpmResultHtml,
  renderRibTableHtml,
  selectRibColumns,
} from "../src/flow/rib_fib";

describe("Device View lazy RIB / FIB helpers", () => {
  test("selectRibColumns hides redundant node column and prioritizes key RIB/FIB fields", () => {
    const cols = selectRibColumns(
      "routes",
      [
        {
          node: "r1",
          vrf: "default",
          network: "10.0.0.0/24",
          protocol: "ospf",
          next_hop_ip: "10.0.12.2",
          next_hop_interface: "GigabitEthernet0/0",
          admin_distance: 110,
          metric: 20,
        },
      ],
      [
        "node",
        "vrf",
        "network",
        "protocol",
        "next_hop_ip",
        "next_hop_interface",
        "admin_distance",
        "metric",
      ],
    );
    expect(cols).not.toContain("node");
    expect(cols.slice(0, 6)).toEqual([
      "vrf",
      "network",
      "protocol",
      "next_hop_ip",
      "next_hop_interface",
      "admin_distance",
    ]);
  });

  test("renderRibTableHtml filters by VRF, protocol, and text search", () => {
    const data = {
      row_count: 3,
      rows: [
        { vrf: "default", network: "10.1.0.0/16", protocol: "ospf", next_hop_ip: "10.0.0.2" },
        { vrf: "CORP", network: "10.2.0.0/16", protocol: "bgp", next_hop_ip: "10.0.0.3" },
        { vrf: "CORP", network: "10.3.0.0/16", protocol: "static", next_hop_ip: "10.0.0.4" },
      ],
    };
    const res = renderRibTableHtml("routes", data, {
      vrfFilter: "CORP",
      protoFilter: "bgp",
      filterText: "10.2",
    });
    expect(res.shown).toBe(1);
    expect(res.total).toBe(3);
    expect(res.html).toContain('data-testid="rib-fib-table"');
    expect(res.html).toContain("10.2.0.0/16");
    expect(res.html).not.toContain("10.3.0.0/16");
  });

  test("renderLpmResultHtml renders winning path and Trace from here link", () => {
    const html = renderLpmResultHtml("scenario:tri", "ent-dist-1", "10.20.30.1", {
      row_count: 1,
      rows: [
        {
          vrf: "CORP",
          network: "10.20.30.0/24",
          protocol: "bgp",
          next_hop_ip: "172.16.0.1",
          next_hop_interface: "Ethernet1",
          admin_distance: 20,
          metric: 0,
        },
      ],
    });
    expect(html).toContain('data-testid="rib-lpm-result"');
    expect(html).toContain("10.20.30.0/24");
    expect(html).toContain("▶ Trace from here");
    expect(html).toContain("reach_src=ent-dist-1");
    expect(html).toContain("reach_dst=10.20.30.1");

    const miss = renderLpmResultHtml("scenario:tri", "ent-dist-1", "198.51.100.9", {
      row_count: 0,
      rows: [],
    });
    expect(miss).toContain("NO_ROUTE");
  });

  test("deep-link builders encode snapshot, device, question, and VRF", () => {
    expect(buildRibWorkbenchUrl("repo:prod", "r1", "bgp_rib", "CORP")).toBe(
      "/?snapshot=repo%3Aprod&tab=workbench&question=bgp_rib&nodes=r1&vrf=CORP",
    );
    expect(buildTraceFromDeviceUrl("repo:prod", "r1", "10.1.2.3")).toBe(
      "/?snapshot=repo%3Aprod&tab=topology&reach_src=r1&reach_dst=10.1.2.3",
    );
  });

  test("normalizes server { table: { columns, rows: [{ values }] } } envelope", () => {
    const res = renderRibTableHtml(
      "bgp_rib",
      {
        row_count: 1,
        table: {
          columns: [{ name: "node" }, { name: "vrf" }, { name: "network" }, { name: "as_path" }],
          rows: [
            {
              values: {
                node: "r1",
                vrf: "default",
                network: "10.99.0.0/24",
                as_path: "65001 65002",
              },
            },
          ],
        },
      },
      {},
    );
    expect(res.shown).toBe(1);
    expect(res.html).toContain("10.99.0.0/24");
    expect(res.html).toContain("65001 65002");
  });
});
