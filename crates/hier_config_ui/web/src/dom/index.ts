import { initStudioControls } from "./controls";
import { initModalsAndDrillDown } from "./drill_modal";
import { initProvenanceExplorer } from "./explorer";
import { bindRawJsonDelegation } from "./neutral_helpers";
import { initTopologyCanvas } from "./topology_canvas";
import { initTopologyProjectionForm, initTopologySvgAndInspector } from "./topology_inspector";
import {
  $,
  asRecord,
  asRecordArray,
  asRecordOrNull,
  bindPrefToggle,
  type CacheLike,
  enc,
  getProp,
  type InspectorController,
  isRecord,
  type JsonObj,
  loadJson,
  type StudioGraph,
  type StudioMeta,
  type StudioRuntime,
  str,
} from "./types";

export function initStudioDom(): void {
  bindPrefToggle("hc-studio-theme", "light", "dark", "studio-theme-toggle", (l) => {
    document.documentElement.dataset.theme = l ? "light" : "dark";
    const b = $("studio-theme-toggle");
    if (b) b.textContent = l ? "☾ Dark" : "☀ Light";
  });

  const meta: StudioMeta = asRecord(loadJson("studio-meta-data"));
  const graphRaw = loadJson("studio-graph-data");
  const graph: StudioGraph | null = isRecord(graphRaw) ? (graphRaw as StudioGraph) : null;
  const catalog: JsonObj[] = asRecordArray(loadJson("studio-catalog-data"));
  const traceData: JsonObj | null = asRecordOrNull(loadJson("studio-trace-data"));
  const initialDeviceModel: JsonObj | null = asRecordOrNull(loadJson("studio-device-model-data"));
  const makeLru = <V>(m: number): CacheLike<string, V> =>
    window.__hcStudio?.LruCache
      ? new window.__hcStudio.LruCache<string, V>(m)
      : new Map<string, V>();
  const deviceModelCache: CacheLike<string, unknown> =
    (window.__hcStudio?.deviceModelLru as CacheLike<string, unknown> | undefined) || makeLru(20);
  const relationshipsCache: CacheLike<string, unknown> =
    (window.__hcStudio?.relationshipsLru as CacheLike<string, unknown> | undefined) || makeLru(20);
  const snapApi = (p: string): string => `/api/v1/snapshots/${enc(str(meta.snapshot))}${p}`;
  const topoHref = (x?: string): string =>
    `/?${[`snapshot=${enc(str(meta.snapshot))}`, "tab=topology", `lens=${enc(str(meta.lens, "l3_routing"))}`, meta.groupBy ? `group_by=${enc(str(meta.groupBy))}` : "", meta.includeMgmt ? "include_mgmt=true" : "", meta.cohortRegex ? `cohort_regex=${enc(str(meta.cohortRegex))}` : "", x || ""].filter(Boolean).join("&")}`;

  const fetchDeviceModel = async (id: string): Promise<JsonObj | null> => {
    if (!(meta.snapshot && id)) return null;
    if (deviceModelCache.has(id)) return asRecordOrNull(deviceModelCache.get(id));
    try {
      const r = await fetch(snapApi(`/devices/${enc(id)}`));
      if (!r.ok) return null;
      const d = (await r.json()) as unknown;
      const rec = asRecordOrNull(d);
      if (rec) deviceModelCache.set(id, rec);
      return rec;
    } catch {
      return null;
    }
  };

  let relAbortController: AbortController | null = null;
  const fetchRelationships = async (q?: string): Promise<JsonObj[]> => {
    if (!meta.snapshot) return [];
    const k = meta.largeFleet && q ? String(q) : "__all__";
    if (relationshipsCache.has(k)) return asRecordArray(relationshipsCache.get(k));
    if (relAbortController) {
      relAbortController.abort();
    }
    const ctrl = new AbortController();
    relAbortController = ctrl;
    try {
      const r = await fetch(
        snapApi(k === "__all__" ? "/relationships" : `/relationships?q=${enc(k)}&limit=50`),
        { signal: ctrl.signal },
      );
      if (ctrl.signal.aborted) return [];
      if (!r.ok) {
        relationshipsCache.set(k, []);
        return [];
      }
      const p = (await r.json()) as unknown;
      const rows = Array.isArray(p) ? asRecordArray(p) : asRecordArray(getProp(p, "relationships"));
      relationshipsCache.set(k, rows);
      return rows;
    } catch {
      if (ctrl.signal.aborted) return [];
      relationshipsCache.set(k, []);
      return [];
    } finally {
      if (relAbortController === ctrl) relAbortController = null;
    }
  };

  const runtime: StudioRuntime = {
    meta,
    graph,
    catalog,
    traceData,
    initialDeviceModel,
    deviceModelCache,
    relationshipsCache,
    snapApi,
    topoHref,
    fetchDeviceModel,
    fetchRelationships,
  };

  bindRawJsonDelegation();
  initProvenanceExplorer(runtime);

  let inspectorRef: InspectorController | null = null;
  const getInspector = (): InspectorController => {
    if (!inspectorRef) throw new Error("Topology inspector not initialized");
    return inspectorRef;
  };
  const modals = initModalsAndDrillDown(runtime, getInspector);
  const inspector = initTopologySvgAndInspector(runtime, modals);
  inspectorRef = inspector;

  initTopologyProjectionForm(runtime, inspector.stage);
  initTopologyCanvas(runtime, inspector);
  initStudioControls(runtime, modals, inspector);
}
