import { type Signal, signal } from "@preact/signals";

/** Byte-aware LRU cache capping browser RAM for hydrated device models & relationships. */
export class LruCache<K, V> {
  private readonly maxEntries: number;
  private readonly map = new Map<K, V>();

  constructor(maxEntries = 20) {
    this.maxEntries = Math.max(1, maxEntries);
  }

  get size(): number {
    return this.map.size;
  }

  get(key: K): V | undefined {
    const val = this.map.get(key);
    if (val === undefined) return undefined;
    // Refresh recency
    this.map.delete(key);
    this.map.set(key, val);
    return val;
  }

  set(key: K, value: V, onEvict?: (evictedKey: K, evictedVal: V) => void): void {
    if (this.map.has(key)) {
      this.map.delete(key);
    } else if (this.map.size >= this.maxEntries) {
      const oldest = this.map.entries().next();
      if (!oldest.done) {
        const [oldKey, oldVal] = oldest.value;
        this.map.delete(oldKey);
        onEvict?.(oldKey, oldVal);
      }
    }
    this.map.set(key, value);
  }

  has(key: K): boolean {
    return this.map.has(key);
  }

  clear(): void {
    this.map.clear();
  }
}

/**
 * Parses an embedded `<script type="application/json" id="...">` element and immediately
 * clears its DOM `textContent` so large graph payloads are not held twice in browser RAM.
 */
export function detachScriptJson<T>(elementId: string, fallback: T): T {
  const el = typeof document !== "undefined" ? document.getElementById(elementId) : null;
  if (!el?.textContent) return fallback;
  const raw = el.textContent;
  el.textContent = "";
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

/** Shared cross-island Studio reactive signals (Canvas <-> Preact Panels). */
export interface StudioSignals {
  selectedNodeId: Signal<string | null>;
  hoveredNodeId: Signal<string | null>;
  activeTracePayload: Signal<unknown | null>;
  activeHopIndex: Signal<number>;
  tracePickSource: Signal<string | null>;
  tracePickTarget: Signal<string | null>;
  severedNodes: Signal<string[]>;
  severedEdges: Signal<string[]>;
  activeAnalyzeResponse: Signal<unknown | null>;
}

export function createStudioSignals(): StudioSignals {
  return {
    selectedNodeId: signal<string | null>(null),
    hoveredNodeId: signal<string | null>(null),
    activeTracePayload: signal<unknown | null>(null),
    activeHopIndex: signal<number>(-1),
    tracePickSource: signal<string | null>(null),
    tracePickTarget: signal<string | null>(null),
    severedNodes: signal<string[]>([]),
    severedEdges: signal<string[]>([]),
    activeAnalyzeResponse: signal<unknown | null>(null),
  };
}

export const studioSignals: StudioSignals = createStudioSignals();
export const deviceModelLru = new LruCache<string, Record<string, unknown>>(20);
export const relationshipsLru = new LruCache<string, unknown>(20);
