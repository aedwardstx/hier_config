import Flatbush from "flatbush";

export interface WireVisualNode {
  id: string;
  label?: string;
  kind?: string;
  role?: string;
  platform?: string;
  epistemic_verdict?: string;
  x?: number;
  y?: number;
  width?: number;
  height?: number;
  tier?: number;
  cluster_id?: string;
  folded_count?: number;
  folded_members?: string[];
  is_snowflake?: boolean;
  member_count?: number;
  members?: string[];
  metadata?: Record<string, string>;
}

export interface WireVisualEdge {
  id: string;
  source: string;
  target: string;
  protocol?: string;
  status?: string;
  label?: string;
  bundle_count?: number;
  metadata?: Record<string, string>;
}

export interface WireVisualGraph {
  nodes?: WireVisualNode[];
  edges?: WireVisualEdge[];
  string_table?: string[];
  layout_mode?: string;
  auto_folded?: boolean;
}

export enum NodeFlag {
  None = 0,
  FoldedCohort = 1 << 0,
  Snowflake = 1 << 1,
  Pinned = 1 << 2,
}

export enum EdgeStatusCode {
  Up = 0,
  Degraded = 1,
  Down = 2,
  Blocked = 3,
  Unknown = 4,
}

export enum VerdictCode {
  Proven = 0,
  Conditional = 1,
  Unverifiable = 2,
}

/** Caps canvas DPR to prevent 60+ MB Retina backing-store allocations on large fleets. */
export function computeCappedDpr(nodeCount: number, devicePixelRatio = 1): number {
  const safeDpr = Number.isFinite(devicePixelRatio) && devicePixelRatio > 0 ? devicePixelRatio : 1;
  return Math.min(safeDpr, nodeCount > 500 ? 1.5 : 2.0);
}

/**
 * Structure-of-Arrays (SoA) TypedArray graph buffer + Flatbush static 2D R-tree.
 * Keeps 5,000 nodes + 20,000 edges in < 4 MB contiguous typed memory with < 0.1 ms
 * frustum culling and pointer hit-testing.
 */
export class GraphBuffer {
  readonly nodeCount: number;
  readonly edgeCount: number;

  // Node geometry & physics SoA buffers
  readonly x: Float32Array;
  readonly y: Float32Array;
  readonly targetX: Float32Array;
  readonly targetY: Float32Array;
  readonly vx: Float32Array;
  readonly vy: Float32Array;
  readonly radius: Float32Array;

  // Compact interned attributes
  readonly roleId: Uint16Array;
  readonly platformId: Uint16Array;
  readonly tier: Uint8Array;
  readonly verdict: Uint8Array;
  readonly nodeFlags: Uint8Array;
  readonly memberCount: Uint32Array;

  // Edge SoA buffers
  readonly edgeSrc: Uint32Array;
  readonly edgeDst: Uint32Array;
  readonly edgeBundleCount: Uint32Array;
  readonly edgeProtoId: Uint8Array;
  readonly edgeStatus: Uint8Array;

  // Interned string tables & lookup maps
  readonly strings: string[];
  readonly nodeIds: string[];
  readonly nodeLabels: string[];
  readonly nodeIndexById = new Map<string, number>();
  readonly memberToCohortIdx = new Map<string, number>();

  private rtree: Flatbush | null = null;

  constructor(wire: WireVisualGraph) {
    const nodes = wire.nodes ?? [];
    const edges = wire.edges ?? [];
    this.nodeCount = nodes.length;
    this.edgeCount = edges.length;

    this.x = new Float32Array(this.nodeCount);
    this.y = new Float32Array(this.nodeCount);
    this.targetX = new Float32Array(this.nodeCount);
    this.targetY = new Float32Array(this.nodeCount);
    this.vx = new Float32Array(this.nodeCount);
    this.vy = new Float32Array(this.nodeCount);
    this.radius = new Float32Array(this.nodeCount);

    this.roleId = new Uint16Array(this.nodeCount);
    this.platformId = new Uint16Array(this.nodeCount);
    this.tier = new Uint8Array(this.nodeCount);
    this.verdict = new Uint8Array(this.nodeCount);
    this.nodeFlags = new Uint8Array(this.nodeCount);
    this.memberCount = new Uint32Array(this.nodeCount);

    this.edgeSrc = new Uint32Array(this.edgeCount);
    this.edgeDst = new Uint32Array(this.edgeCount);
    this.edgeBundleCount = new Uint32Array(this.edgeCount);
    this.edgeProtoId = new Uint8Array(this.edgeCount);
    this.edgeStatus = new Uint8Array(this.edgeCount);

    this.strings = wire.string_table ? [...wire.string_table] : [];
    const stringToId = new Map<string, number>();
    for (let i = 0; i < this.strings.length; i++) {
      const s = this.strings[i];
      if (s !== undefined) stringToId.set(s, i);
    }
    const intern = (s: string | undefined): number => {
      const key = s ?? "";
      const existing = stringToId.get(key);
      if (existing !== undefined) return existing;
      const next = this.strings.length;
      this.strings.push(key);
      stringToId.set(key, next);
      return next;
    };

    this.nodeIds = new Array<string>(this.nodeCount);
    this.nodeLabels = new Array<string>(this.nodeCount);

    for (let i = 0; i < this.nodeCount; i++) {
      const n = nodes[i];
      if (!n) continue;
      this.nodeIds[i] = n.id;
      this.nodeLabels[i] = n.label ?? n.id;
      this.nodeIndexById.set(n.id, i);

      const nx = n.x ?? 0;
      const ny = n.y ?? 0;
      this.x[i] = nx;
      this.y[i] = ny;
      this.targetX[i] = nx;
      this.targetY[i] = ny;
      this.radius[i] = Math.max(14, Math.min(44, (n.width ?? 44) * 0.5));

      this.roleId[i] = intern(n.role ?? n.kind ?? "device");
      this.platformId[i] = intern(n.platform ?? "");
      this.tier[i] = Math.min(255, Math.max(0, n.tier ?? 0));

      const v = (n.epistemic_verdict ?? "proven").toLowerCase();
      this.verdict[i] =
        v === "unverifiable"
          ? VerdictCode.Unverifiable
          : v === "conditional"
            ? VerdictCode.Conditional
            : VerdictCode.Proven;

      let flags = NodeFlag.None;
      const count = n.folded_count ?? n.member_count ?? 1;
      const isCohort = n.kind === "folded_cohort" || n.kind === "FoldedCohort" || count > 1;
      if (isCohort) flags |= NodeFlag.FoldedCohort;
      if (n.is_snowflake || n.metadata?.snowflake === "true") flags |= NodeFlag.Snowflake;
      this.nodeFlags[i] = flags;
      this.memberCount[i] = count;

      const members = n.folded_members ?? n.members;
      if (members) {
        for (const m of members) {
          this.memberToCohortIdx.set(m, i);
        }
      }
    }

    for (let eIdx = 0; eIdx < this.edgeCount; eIdx++) {
      const e = edges[eIdx];
      if (!e) continue;
      this.edgeSrc[eIdx] = this.nodeIndexById.get(e.source) ?? 0xffffffff;
      this.edgeDst[eIdx] = this.nodeIndexById.get(e.target) ?? 0xffffffff;
      this.edgeBundleCount[eIdx] = e.bundle_count ?? 1;
      this.edgeProtoId[eIdx] = intern((e.protocol ?? "l3").toLowerCase()) & 0xff;
      const st = (e.status ?? "up").toLowerCase();
      this.edgeStatus[eIdx] =
        st === "down" || st === "incompatible"
          ? EdgeStatusCode.Down
          : st === "blocked"
            ? EdgeStatusCode.Blocked
            : st === "degraded"
              ? EdgeStatusCode.Degraded
              : st === "unknown"
                ? EdgeStatusCode.Unknown
                : EdgeStatusCode.Up;
    }

    this.rebuildSpatialIndex();
  }

  /** Total contiguous TypedArray memory footprint in bytes. */
  typedByteLength(): number {
    return (
      this.x.byteLength +
      this.y.byteLength +
      this.targetX.byteLength +
      this.targetY.byteLength +
      this.vx.byteLength +
      this.vy.byteLength +
      this.radius.byteLength +
      this.roleId.byteLength +
      this.platformId.byteLength +
      this.tier.byteLength +
      this.verdict.byteLength +
      this.nodeFlags.byteLength +
      this.memberCount.byteLength +
      this.edgeSrc.byteLength +
      this.edgeDst.byteLength +
      this.edgeBundleCount.byteLength +
      this.edgeProtoId.byteLength +
      this.edgeStatus.byteLength
    );
  }

  /** Rebuilds the Flatbush static 2D R-tree over all node discs. */
  rebuildSpatialIndex(): void {
    if (this.nodeCount === 0) {
      this.rtree = null;
      return;
    }
    const index = new Flatbush(this.nodeCount);
    for (let i = 0; i < this.nodeCount; i++) {
      const cx = this.x[i] ?? 0;
      const cy = this.y[i] ?? 0;
      const r = this.radius[i] ?? 20;
      index.add(cx - r, cy - r, cx + r, cy + r);
    }
    index.finish();
    this.rtree = index;
  }

  /** Returns indices of all nodes intersecting the viewport AABB (`[minX, minY, maxX, maxY]`). */
  queryViewport(minX: number, minY: number, maxX: number, maxY: number): number[] {
    if (!this.rtree) return [];
    return this.rtree.search(minX, minY, maxX, maxY);
  }

  /** Hit-tests the closest node disc under world coordinate `(wx, wy)`. */
  hitTestNode(wx: number, wy: number, pad = 6): number {
    if (!this.rtree) return -1;
    const candidates = this.rtree.search(wx - pad, wy - pad, wx + pad, wy + pad);
    let bestIdx = -1;
    let bestDistSq = Number.POSITIVE_INFINITY;
    for (const idx of candidates) {
      const dx = wx - (this.x[idx] ?? 0);
      const dy = wy - (this.y[idx] ?? 0);
      const r = (this.radius[idx] ?? 20) + pad;
      const d2 = dx * dx + dy * dy;
      if (d2 <= r * r && d2 < bestDistSq) {
        bestDistSq = d2;
        bestIdx = idx;
      }
    }
    return bestIdx;
  }

  /** Resolves a device hostname to its visible node index, or its enclosing folded cohort index. */
  resolveVisualAnchor(
    deviceName: string,
  ): { nodeIndex: number; folded: boolean; label: string } | null {
    const direct = this.nodeIndexById.get(deviceName);
    if (direct !== undefined) {
      return { nodeIndex: direct, folded: false, label: this.nodeLabels[direct] ?? deviceName };
    }
    const cohortIdx = this.memberToCohortIdx.get(deviceName);
    if (cohortIdx !== undefined) {
      const count = this.memberCount[cohortIdx] ?? 1;
      const base = this.nodeLabels[cohortIdx] ?? this.nodeIds[cohortIdx] ?? "cohort";
      return { nodeIndex: cohortIdx, folded: true, label: `${base} [×${count}]` };
    }
    return null;
  }
}
