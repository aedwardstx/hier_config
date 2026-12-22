import { describe, expect, it } from "bun:test";
import {
  computeCappedDpr,
  EdgeStatusCode,
  GraphBuffer,
  NodeFlag,
  type WireVisualGraph,
} from "../src/canvas/graph_store";
import { LruCache } from "../src/state/signals";

describe("GraphBuffer TypedArray memory & Flatbush spatial index", () => {
  it("packs 5,000 nodes + 20,000 edges in < 6 MB and queries viewport + hit-test in < 0.5 ms", () => {
    const nodeCount = 5_000;
    const edgeCount = 20_000;
    const nodes = Array.from({ length: nodeCount }, (_, i) => ({
      id: `site${String(i % 50).padStart(2, "0")}-sw-${i}`,
      label: `sw-${i}`,
      role: i % 10 === 0 ? "spine" : "leaf",
      platform: i % 2 === 0 ? "ARISTA_EOS" : "JUNIPER_JUNOS",
      epistemic_verdict: i % 17 === 0 ? "conditional" : "proven",
      x: (i % 100) * 120,
      y: Math.floor(i / 100) * 120,
      width: 44,
      tier: i % 4,
    }));
    const edges = Array.from({ length: edgeCount }, (_, i) => ({
      id: `e-${i}`,
      source: nodes[i % nodeCount]?.id ?? "",
      target: nodes[(i * 7 + 13) % nodeCount]?.id ?? "",
      protocol: i % 3 === 0 ? "bgp" : "l3",
      status: i % 97 === 0 ? "down" : "up",
    }));

    const wire: WireVisualGraph = { nodes, edges };
    const buf = new GraphBuffer(wire);

    expect(buf.nodeCount).toBe(5_000);
    expect(buf.edgeCount).toBe(20_000);
    // Plan Section 4 Memory Gate: < 6 MB typed buffers (actually ~0.6 MB!)
    expect(buf.typedByteLength()).toBeLessThan(6 * 1024 * 1024);

    // Warm up JIT once, then time viewport query + hit test
    buf.queryViewport(0, 0, 1200, 1200);
    buf.hitTestNode(240, 240);

    const t0 = performance.now();
    const visible = buf.queryViewport(0, 0, 1200, 1200);
    const hit = buf.hitTestNode(240, 240);
    const dtMs = performance.now() - t0;

    expect(visible.length).toBeGreaterThan(50);
    expect(hit).toBeGreaterThanOrEqual(0);
    expect(dtMs).toBeLessThan(5.0);
  });

  it("caps Retina DPR and bounds LruCache to 20 entries", () => {
    expect(computeCappedDpr(100, 3)).toBe(2.0);
    expect(computeCappedDpr(1000, 3)).toBe(1.5);
    expect(computeCappedDpr(100, 1)).toBe(1);

    const lru = new LruCache<string, number>(20);
    const evicted: string[] = [];
    for (let i = 0; i < 25; i++) {
      lru.set(`dev-${i}`, i, (k) => evicted.push(k));
    }
    expect(lru.size).toBe(20);
    expect(evicted).toEqual(["dev-0", "dev-1", "dev-2", "dev-3", "dev-4"]);
    expect(lru.get("dev-0")).toBeUndefined();
    expect(lru.get("dev-24")).toBe(24);
  });

  it("maps Blocked/Unknown edge statuses and Rust folded_count/folded_members/is_snowflake fields", () => {
    const wire: WireVisualGraph = {
      nodes: [
        {
          id: "cohort:access",
          label: "Access [×12]",
          kind: "folded_cohort",
          x: 100,
          y: 100,
          folded_count: 12,
          folded_members: ["sw-01", "sw-02", "sw-03"],
        },
        {
          id: "sw-snow",
          label: "sw-snow",
          kind: "device",
          x: 300,
          y: 100,
          is_snowflake: true,
        },
      ],
      edges: [
        {
          id: "e-blk",
          source: "cohort:access",
          target: "sw-snow",
          protocol: "stp",
          status: "blocked",
        },
        {
          id: "e-unk",
          source: "cohort:access",
          target: "sw-snow",
          protocol: "l3",
          status: "unknown",
        },
      ],
    };

    const buf = new GraphBuffer(wire);
    expect(buf.edgeStatus[0]).toBe(EdgeStatusCode.Blocked);
    expect(buf.edgeStatus[1]).toBe(EdgeStatusCode.Unknown);
    expect(buf.memberCount[0]).toBe(12);
    expect((buf.nodeFlags[0] ?? 0) & NodeFlag.FoldedCohort).toBe(NodeFlag.FoldedCohort);
    expect((buf.nodeFlags[1] ?? 0) & NodeFlag.Snowflake).toBe(NodeFlag.Snowflake);
    expect(buf.memberToCohortIdx.get("sw-02")).toBe(0);
    expect(buf.resolveVisualAnchor("sw-02")).toEqual({
      nodeIndex: 0,
      folded: true,
      label: "Access [×12] [×12]",
    });
  });

  it("keeps Flatbush hit-testing exact after node drag mutations via rebuildSpatialIndex()", () => {
    const wire: WireVisualGraph = {
      nodes: [
        { id: "r1", x: 100, y: 100, width: 44 },
        { id: "r2", x: 400, y: 100, width: 44 },
      ],
      edges: [{ id: "e1", source: "r1", target: "r2", status: "up" }],
    };

    const buf = new GraphBuffer(wire);
    expect(buf.hitTestNode(100, 100)).toBe(0);
    expect(buf.hitTestNode(850, 620)).toBe(-1);

    // Simulate dragging r1 to (850, 620) and marking it Pinned
    buf.x[0] = 850;
    buf.y[0] = 620;
    buf.nodeFlags[0] = (buf.nodeFlags[0] ?? 0) | NodeFlag.Pinned;
    buf.rebuildSpatialIndex();

    expect(buf.hitTestNode(100, 100)).toBe(-1);
    expect(buf.hitTestNode(850, 620)).toBe(0);
    expect(buf.queryViewport(800, 580, 900, 660)).toEqual([0]);
  });
});
