import { describe, expect, it } from "bun:test";
import { render } from "@testing-library/preact";
import { GraphBuffer } from "../src/canvas/graph_store";
import { HopDecisionCard } from "../src/components/NeutralInspector";
import {
  buildFiveTupleRequest,
  buildIsolatePathUrl,
  buildMultipathDag,
  renderPathsOnCanvas2D,
  renderPathsOnSvg,
  type TracePayloadWire,
} from "../src/flow/path_viz";

describe("Multipath Traffic Path Visualization (Canvas2D + SVG + Folded Cohorts)", () => {
  const graph = new GraphBuffer({
    nodes: [
      { id: "leaf-1", x: 100, y: 100, width: 44 },
      { id: "spine-1", x: 300, y: 50, width: 44 },
      { id: "spine-2", x: 300, y: 180, width: 44 },
      {
        id: "cohort:dc-edge",
        label: "dc-edge",
        kind: "folded_cohort",
        member_count: 336,
        members: ["dc-edge-fw-01", "dc-edge-fw-02"],
        x: 520,
        y: 110,
        width: 60,
      },
    ],
    edges: [],
  });

  const payload: TracePayloadWire = {
    traces: [
      {
        disposition: "ACCEPTED",
        hops: [
          { node: "leaf-1", vrf: "pcid", vni: 10050, egress_interface: "Ethernet1" },
          { node: "spine-1", ingress_interface: "Ethernet1", egress_interface: "Ethernet2" },
          { node: "dc-edge-fw-01", ingress_interface: "port1", matched_prefix: "198.51.100.0/24" },
        ],
      },
      {
        disposition: "DENIED_IN",
        hops: [
          { node: "leaf-1", vrf: "pcid", egress_interface: "Ethernet2" },
          {
            node: "spine-2",
            ingress_interface: "Ethernet1",
            acl_name: "EDGE_IN",
            acl_line: "deny tcp any any eq 23",
            disposition: "DENIED_IN",
          },
        ],
      },
    ],
  };

  it("renders all ECMP branches, ACL drop markers, overlay hops, and folded-cohort anchors in Canvas2D and SVG", () => {
    const dag = buildMultipathDag(payload, graph);
    expect(dag.branchCount).toBe(2);
    expect(dag.segments.length).toBe(3);
    expect(dag.drops.length).toBe(1);
    expect(dag.drops[0]?.device).toBe("spine-2");
    expect(dag.drops[0]?.reason).toContain("deny tcp any any eq 23");
    expect(dag.hasFoldedHops).toBe(true);
    expect(dag.badges.some((b) => b.folded && b.anchorLabel.includes("×336"))).toBe(true);
    expect(dag.segments.some((s) => s.isOverlay && s.encapLabel === "VXLAN VNI 10050")).toBe(true);

    // Canvas2D mock draw verification (works for > 120-node topologies)
    const calls: string[] = [];
    const mockCtx = {
      save: () => calls.push("save"),
      restore: () => calls.push("restore"),
      beginPath: () => calls.push("beginPath"),
      moveTo: () => {},
      quadraticCurveTo: () => calls.push("curve"),
      stroke: () => calls.push("stroke"),
      setLineDash: () => {},
      arc: () => calls.push("arc"),
      fill: () => calls.push("fill"),
      fillText: () => calls.push("text"),
      strokeStyle: "",
      fillStyle: "",
      lineWidth: 1,
      textAlign: "center",
      textBaseline: "middle",
      font: "",
    } as unknown as CanvasRenderingContext2D;
    renderPathsOnCanvas2D(mockCtx, dag, graph, 0.25);
    expect(calls.filter((c) => c === "curve").length).toBe(3);
    expect(calls.filter((c) => c === "stroke").length).toBe(3);

    // SVG overlay verification (works for <= 120-node topologies)
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    const drawn = renderPathsOnSvg(svg, dag, graph);
    expect(drawn).toBe(4); // 3 segments + 1 drop marker
    expect(svg.querySelectorAll("#viz-flow-layer path").length).toBe(3);
    expect(svg.querySelectorAll('[data-drop-device="spine-2"]').length).toBe(1);
  });

  it("builds 5-tuple TraceRequest, Isolate Path URL, and HopDecisionCard", () => {
    const req = buildFiveTupleRequest({
      startNode: "leaf-1",
      srcIp: "10.1.0.1",
      dstIp: "198.51.100.10",
      protocol: "udp",
      dstPort: "53",
      vrf: "pcid",
    });
    expect(req).toEqual({
      start_node: "leaf-1",
      src_ip: "10.1.0.1",
      dst_ip: "198.51.100.10",
      protocol: "udp",
      dst_port: 53,
      start_vrf: "pcid",
    });

    const url = buildIsolatePathUrl("repo:snapshots", "l3_routing", ["leaf-1", "spine-1"]);
    expect(url).toContain("fold=false");
    expect(url).toContain("node_regex=");

    const { container } = render(
      <HopDecisionCard
        hop={{
          node: "spine-2",
          vrf: "pcid",
          ingress_interface: "Ethernet1",
          egress_interface: "Ethernet2",
          matched_prefix: "198.51.100.0/24",
          route_protocol: "bgp",
          acl_name: "EDGE_IN",
          acl_line: "deny tcp any any eq 23",
          nat_pre: "10.1.0.1",
          nat_post: "203.0.113.5",
          vni: 10050,
          disposition: "DENIED_IN",
        }}
        hopNumber={2}
        foldedCohortLabel="dc-edge [×336]"
      />,
    );
    const text = container.textContent ?? "";
    expect(text).toContain("Hop 2: spine-2");
    expect(text).toContain("EDGE_IN");
    expect(text).toContain("10.1.0.1 → 203.0.113.5");
    expect(text).toContain("VXLAN VNI 10050");
    expect(text).toContain("dc-edge [×336]");
  });
});
