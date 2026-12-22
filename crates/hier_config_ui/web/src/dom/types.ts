import type { WireVisualGraph } from "../canvas/graph_store";

declare global {
  interface Window {
    __hcSyncDrawerReserve?: () => void;
  }
}

export type JsonObj = Record<string, unknown>;

export interface CacheLike<K, V> {
  get(key: K): V | undefined;
  set(key: K, value: V): unknown;
  has(key: K): boolean;
  clear?(): void;
}

export interface StudioMeta {
  snapshot?: string;
  lens?: string;
  groupBy?: string;
  includeMgmt?: boolean;
  cohortRegex?: string;
  tab?: string;
  diagEnabled?: boolean;
  [key: string]: unknown;
}

export interface VlanIfaceItem {
  name: string;
  iface: JsonObj;
  role?: string;
}

export interface VlanInterfaceAssoc {
  svi: VlanIfaceItem[];
  access: VlanIfaceItem[];
  voice: VlanIfaceItem[];
  trunkNative: VlanIfaceItem[];
  trunkAllowed: VlanIfaceItem[];
  other: VlanIfaceItem[];
  totalUnique: number;
}

export interface RenderCtx {
  device?: string;
  key?: string;
}

export type BucketDef = [key: string, title: string, badge?: string];

export interface DrillEntry {
  kind: string;
  name: string;
  device: string;
  extra?: string;
  label?: string;
}

export interface UsageIndex {
  unused?: Record<string, unknown>;
  referenced_by?: Record<string, unknown>;
  [key: string]: unknown;
}

export type Point2D = [number, number];

export interface RectBox {
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface StudioCluster {
  id: string;
  label: string;
  cx: number;
  cy: number;
  radius?: number;
  member_ids?: string[];
  hull?: Point2D[];
  _colorIdx?: number;
  _outlierTethers?: Array<{
    fromX: number;
    fromY: number;
    toX: number;
    toY: number;
    nodeId: string;
  }>;
}

export interface StudioGroup {
  kind?: string;
  member_ids?: string[];
}

export interface StudioGraphStats {
  visible_nodes: number;
  visible_edges: number;
  folded_cohorts: number;
  snowflake_count: number;
}

export interface StudioNode {
  id: string;
  label?: string;
  kind?: string;
  role?: string;
  platform?: string;
  epistemic_verdict?: string;
  is_snowflake?: boolean;
  tier_label?: string;
  x?: number;
  y?: number;
  width?: number;
  height?: number;
  tier?: number;
  cluster_id?: string;
  member_count?: number;
  members?: string[];
  metadata?: Record<string, string>;
  _vx?: number;
  _vy?: number;
  [key: string]: unknown;
}

export interface StudioEdge {
  id: string;
  source: string;
  target: string;
  protocol?: string;
  status?: string;
  label?: string;
  bundle_count?: number;
  metadata?: Record<string, string>;
  [key: string]: unknown;
}

export interface StudioGraph extends WireVisualGraph {
  nodes?: StudioNode[];
  edges?: StudioEdge[];
  clusters?: StudioCluster[];
  groups?: StudioGroup[];
  stats?: StudioGraphStats;
  lens?: string;
  [key: string]: unknown;
}

export interface ResolvedEdge {
  edge: StudioEdge;
  s: StudioNode;
  t: StudioNode;
}

export interface LeafFanGroup {
  sig: string;
  hubs: string[];
  members: StudioNode[];
  x: number;
  y: number;
}

export const isRecord = (v: unknown): v is JsonObj =>
  typeof v === "object" && v !== null && !Array.isArray(v);

export const asRecord = (v: unknown): JsonObj => (isRecord(v) ? v : {});

export const asRecordOrNull = (v: unknown): JsonObj | null => (isRecord(v) ? v : null);

export const asArray = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);

export const asRecordArray = (v: unknown): JsonObj[] =>
  Array.isArray(v) ? v.filter(isRecord) : [];

export const asStringArray = (v: unknown): string[] =>
  Array.isArray(v) ? v.map((x) => String(x ?? "")) : [];

export const str = (v: unknown, fallback = ""): string =>
  v === null || v === undefined ? fallback : String(v);

export const num = (v: unknown, fallback = 0): number => {
  const n = Number(v);
  return Number.isFinite(n) ? n : fallback;
};

export const objEntries = (v: unknown): [string, unknown][] =>
  isRecord(v) ? Object.entries(v) : [];

export const objKeys = (v: unknown): string[] => (isRecord(v) ? Object.keys(v) : []);

export const objValues = (v: unknown): unknown[] => (isRecord(v) ? Object.values(v) : []);

export const getRec = (v: unknown, key: string): JsonObj => (isRecord(v) ? asRecord(v[key]) : {});

export const getProp = (v: unknown, key: string): unknown => (isRecord(v) ? v[key] : undefined);

export const $ = (id: string): HTMLElement | null => document.getElementById(id);
export const $$ = (sel: string, root: ParentNode = document): NodeListOf<Element> =>
  root.querySelectorAll(sel);
export const enc = encodeURIComponent;
export const readStore = (k: string): string | null => {
  try {
    return localStorage.getItem(k);
  } catch {
    return null;
  }
};
export const writeStore = (k: string, v: string): void => {
  try {
    localStorage.setItem(k, v);
  } catch {}
};
export const loadJson = (id: string): unknown => {
  const el = $(id);
  if (!el) return null;
  const raw = el.textContent || "null";
  el.textContent = "";
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    return null;
  }
};
export const escapeHtml = (s: unknown): string =>
  String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
export const pill = (txt: unknown, cls = ""): string =>
  `<span class="pill${cls ? ` ${cls}` : ""}">${escapeHtml(txt)}</span>`;
export const section = (title: string, body: string): string =>
  `<div class="drawer-section"><div class="drawer-section-title">${title}</div>${body}</div>`;
export const postJson = (url: string, body: unknown): Promise<Response> =>
  fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });

export const onClick = (id: string, fn: (ev: MouseEvent) => void): void => {
  $(id)?.addEventListener("click", fn);
};
export const bindPrefToggle = (
  key: string,
  altVal: string,
  defVal: string,
  btnId: string,
  apply: (active: boolean) => void,
): void => {
  let cur = readStore(key) === altVal;
  apply(cur);
  onClick(btnId, () => {
    cur = !cur;
    writeStore(key, cur ? altVal : defVal);
    apply(cur);
  });
};
export const bindTextFilter = (
  inp: HTMLInputElement | null,
  getItems: () => Iterable<HTMLElement> | NodeListOf<HTMLElement> | HTMLElement[],
): void => {
  inp?.addEventListener("input", () => {
    const q = inp.value.trim().toLowerCase();
    for (const el of getItems()) {
      el.style.display = !q || (el.textContent || "").toLowerCase().includes(q) ? "" : "none";
    }
  });
};

export const DOMAIN_DEFS: [string, string][] = [
  ["system", "System Identity"],
  ["vrfs", "VRFs"],
  ["interfaces", "Interfaces"],
  ["routing", "Routing (BGP/OSPF/IS-IS)"],
  ["policy", "Route Policies"],
  ["switching", "L2 / Switching / STP"],
  ["security", "Security / ACLs / NAT"],
  ["overlays", "Overlays / MPLS / SRv6"],
  ["services", "Services / VIP LB / QoS"],
  ["management", "Management Plane"],
];

export const formatRedacted = (val: unknown): string => {
  const s = String(val ?? "");
  return s.includes("<REDACTED>")
    ? `${escapeHtml(s.replace(/<REDACTED>/g, ""))}<span class="secret-badge">🔒 REDACTED</span>`
    : escapeHtml(s);
};

export const isEmptyVal = (v: unknown): boolean =>
  v === null ||
  v === undefined ||
  v === "" ||
  (Array.isArray(v) && !v.length) ||
  (typeof v === "object" && !Array.isArray(v) && !Object.keys(v).length);

export const domainCount = (neutral: JsonObj | null | undefined, slug: string): number => {
  const val = neutral?.[slug];
  let total = 0;
  if (val !== undefined && val !== null) {
    if (Array.isArray(val)) total = val.length;
    else if (isRecord(val)) {
      if (slug === "vrfs" || slug === "interfaces") total = Object.keys(val).length;
      else {
        total = Object.values(val).reduce<number>(
          (acc, v) =>
            v === null || v === undefined
              ? acc
              : Array.isArray(v)
                ? acc + v.length
                : isRecord(v)
                  ? acc + Object.keys(v).length
                  : acc + 1,
          0,
        );
      }
    } else {
      total = 1;
    }
  }
  if (slug === "management" && isRecord(neutral?.secrets)) {
    total += Object.keys(neutral.secrets).length;
  }
  return total;
};

export const copyText = async (text: string): Promise<void> => {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  document.body.appendChild(ta);
  ta.select();
  document.execCommand("copy");
  ta.remove();
};

export const formatDomainRaw = (neutral: JsonObj, dom: string, device: string): string =>
  neutral[dom] !== undefined
    ? JSON.stringify(neutral[dom], null, 2)
    : `{ /* no '${dom}' configuration on ${device} */ }`;

export const bindModal = (
  modal: Element | null,
  closeId: string | null,
  onClose: () => void = () => {
    modal?.classList.remove("is-open");
  },
): (() => void) => {
  if (closeId) $(closeId)?.addEventListener("click", onClose);
  modal?.addEventListener("click", (ev) => {
    if (ev.target === modal) onClose();
  });
  return onClose;
};

export const bindFilterPills = (
  root: ParentNode,
  attr: string,
  onSelect: (val: string) => void,
): void => {
  $$(`[${attr}]`, root).forEach((btn) => {
    btn.addEventListener("click", () => {
      $$(`[${attr}]`, root).forEach((b) => {
        b.classList.toggle("active", b === btn);
      });
      onSelect(btn.getAttribute(attr) || "all");
    });
  });
};

export interface StudioRuntime {
  meta: StudioMeta;
  graph: StudioGraph | null;
  catalog: JsonObj[];
  traceData: JsonObj | null;
  initialDeviceModel: JsonObj | null;
  deviceModelCache: CacheLike<string, unknown>;
  relationshipsCache: CacheLike<string, unknown>;
  snapApi: (p: string) => string;
  topoHref: (x?: string) => string;
  fetchDeviceModel: (id: string) => Promise<JsonObj | null>;
  fetchRelationships: (q?: string) => Promise<JsonObj[]>;
}

export interface ModalController {
  modelModal: HTMLElement | null;
  modelModalTitle: HTMLElement | null;
  modelModalSub: HTMLElement | null;
  modelModalBody: HTMLElement | null;
  closeModelModal: () => void;
  closeDrillModal: () => void;
  openDrillDown: (entry: DrillEntry, reset?: boolean) => void;
}

export type LabelsMode = "auto" | "on" | "off";

export interface InspectorController {
  stage: HTMLElement | null;
  svg: SVGSVGElement | null;
  drawer: HTMLElement | null;
  openDeviceInspector: (nodeId: string) => void;
  openEdgeInspector: (edgeId: string) => void;
  closeDrawer: () => void;
  focusNode: (nodeId: string) => void;
  fitCanvas: (initial?: boolean) => void;
  bindJumpNodes: (root: ParentNode) => void;
  syncDrawerReserve: () => void;
  applySvgDensity: (compact: boolean) => void;
  applySvgLabels: (mode: LabelsMode) => void;
  syncSvgZoomReadout: () => void;
  getSelectedNodeId: () => string | null;
  getSelectedEdgeId: () => string | null;
}
