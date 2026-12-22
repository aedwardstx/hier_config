import uFuzzy from "@leeoniya/ufuzzy";

export interface PaletteItem {
  id: string;
  kind: "device" | "dataset" | "question" | "vrf" | "link";
  label: string;
  subtitle?: string;
}

const fuzzy = new uFuzzy({ intraMode: 1, intraIns: 6, intraSub: 1, intraTrn: 1, intraDel: 1 });

/**
 * Instant fuzzy filter powered by `@leeoniya/ufuzzy` for `⌘K` Command Palette search
 * across 4,600+ devices, VRFs, datasets, and verification questions.
 */
export function filterPaletteItems(
  items: readonly PaletteItem[],
  query: string,
  limit = 40,
): PaletteItem[] {
  const q = query.trim();
  if (!q) return items.slice(0, limit);
  const haystack = items.map((it) => `${it.label} ${it.subtitle ?? ""} ${it.kind}`);
  const idxs = fuzzy.filter(haystack, q);
  if (!idxs || idxs.length === 0) return [];
  const info = fuzzy.info(idxs, haystack, q);
  const order = fuzzy.sort(info, haystack, q);
  const out: PaletteItem[] = [];
  for (let i = 0; i < order.length && out.length < limit; i++) {
    const ordIdx = order[i];
    if (ordIdx === undefined) continue;
    const origIdx = info.idx[ordIdx];
    if (origIdx === undefined) continue;
    const item = items[origIdx];
    if (item) out.push(item);
  }
  return out;
}
