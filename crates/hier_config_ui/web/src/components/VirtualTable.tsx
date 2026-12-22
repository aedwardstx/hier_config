import {
  elementScroll,
  observeElementOffset,
  observeElementRect,
  Virtualizer,
} from "@tanstack/virtual-core";
import { useEffect, useRef, useState } from "preact/hooks";

export interface VirtualColumn<T> {
  key: string;
  header: string;
  render?: (row: T) => string;
}

export interface VirtualTableProps<T extends Record<string, unknown>> {
  rows: readonly T[];
  columns: readonly VirtualColumn<T>[];
  rowHeight?: number;
  viewportHeight?: number;
  overscan?: number;
  tableId?: string;
}

/**
 * Virtualized table powered by `@tanstack/virtual-core`.
 * Even with 4,600+ rows, only ~20-40 visible `<tr>` DOM nodes are mounted at once.
 */
export function VirtualTable<T extends Record<string, unknown>>({
  rows,
  columns,
  rowHeight = 32,
  viewportHeight = 360,
  overscan = 5,
  tableId,
}: VirtualTableProps<T>) {
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const [, setTick] = useState(0);

  const virtualizerRef = useRef<Virtualizer<HTMLDivElement, Element> | null>(null);
  if (!virtualizerRef.current) {
    virtualizerRef.current = new Virtualizer<HTMLDivElement, Element>({
      count: rows.length,
      getScrollElement: () => scrollRef.current,
      estimateSize: () => rowHeight,
      overscan,
      scrollToFn: elementScroll,
      observeElementRect: (instance, cb) => {
        const el = instance.scrollElement;
        if (!el || el.clientHeight === 0) {
          cb({ width: 800, height: viewportHeight });
          return () => {};
        }
        return observeElementRect(instance, cb);
      },
      observeElementOffset,
      initialRect: { width: 800, height: viewportHeight },
      onChange: () => setTick((t) => t + 1),
    });
  }

  const virtualizer = virtualizerRef.current;
  virtualizer.setOptions({
    ...virtualizer.options,
    count: rows.length,
    estimateSize: () => rowHeight,
    overscan,
  });
  virtualizer._willUpdate();

  useEffect(() => {
    return virtualizer._didMount();
  }, [virtualizer]);

  const virtualItems = virtualizer.getVirtualItems();
  const totalHeight = virtualizer.getTotalSize();

  return (
    <div
      ref={scrollRef}
      class="table-wrap"
      data-testid="virtual-table-wrap"
      style={{ maxHeight: `${viewportHeight}px`, overflowY: "auto", position: "relative" }}
    >
      <table
        id={tableId}
        data-virtualized="true"
        style={{ width: "100%", borderCollapse: "collapse" }}
      >
        <thead>
          <tr>
            {columns.map((col) => (
              <th key={col.key}>{col.header}</th>
            ))}
          </tr>
        </thead>
        <tbody style={{ height: `${totalHeight}px`, position: "relative" }}>
          {virtualItems.map((vi) => {
            const row = rows[vi.index];
            if (!row) return null;
            return (
              <tr key={vi.index} data-virtual-index={vi.index}>
                {columns.map((col) => {
                  const rawVal = row[col.key];
                  const txt = col.render
                    ? col.render(row)
                    : rawVal === null || rawVal === undefined
                      ? ""
                      : String(rawVal);
                  return (
                    <td key={col.key} class="mono">
                      {txt}
                    </td>
                  );
                })}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
