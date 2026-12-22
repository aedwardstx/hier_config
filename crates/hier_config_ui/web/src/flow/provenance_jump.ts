// Bidirectional NeutralConfig <-> Source CLI line provenance highlighting.

export interface SectionCitationWire {
  device?: string;
  source_file?: string | null;
  line_start: number;
  line_end: number;
  stanza?: string;
}

export type SectionCitationsMap = Record<string, SectionCitationWire[]>;

const MAX_PROVENANCE_CHIPS = 24;

export function formatCitationSpan(start: number, end: number): string {
  return start === end ? `L${start}` : `L${start}–L${end}`;
}

function parsePositiveInt(raw: string | null): number | null {
  if (!raw) return null;
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}

function getIndicator(root: ParentNode): HTMLElement | null {
  return root.querySelector<HTMLElement>("#provenance-indicator");
}

function clearLineHighlights(root: ParentNode): void {
  for (const el of root.querySelectorAll(".cli-line-cited")) {
    el.classList.remove("cli-line-cited");
  }
}

function clearChipHighlights(root: ParentNode): void {
  for (const el of root.querySelectorAll(".cite-chip-active")) {
    el.classList.remove("cite-chip-active");
  }
}

export function highlightCliRange(
  start: number,
  end: number,
  label: string,
  root: ParentNode = document,
): number {
  const lo = Math.min(start, end);
  const hi = Math.max(start, end);
  clearLineHighlights(root);
  clearChipHighlights(root);

  let firstEl: HTMLElement | null = null;
  let highlighted = 0;

  for (let line = lo; line <= hi; line += 1) {
    const el =
      root.querySelector<HTMLElement>(`#cli-line-${line}`) ??
      root.querySelector<HTMLElement>(`.cli-line[data-cli-line="${line}"]`);
    if (el) {
      el.classList.add("cli-line-cited");
      if (!firstEl) firstEl = el;
      highlighted += 1;
    }
  }

  for (const chip of root.querySelectorAll<HTMLElement>("[data-cite-start]")) {
    const cs = parsePositiveInt(chip.getAttribute("data-cite-start"));
    const ce = parsePositiveInt(chip.getAttribute("data-cite-end")) ?? cs;
    const cl = chip.getAttribute("data-cite-label") ?? "";
    if (cs === lo && ce === hi && (label === "" || cl === label)) {
      chip.classList.add("cite-chip-active");
    }
  }

  if (firstEl && typeof firstEl.scrollIntoView === "function") {
    firstEl.scrollIntoView({ behavior: "smooth", block: "center" });
  }

  const indicator = getIndicator(root);
  if (indicator) {
    const span = formatCitationSpan(lo, hi);
    indicator.textContent = label ? `Highlighted ${span} · ${label}` : `Highlighted ${span}`;
  }

  return highlighted;
}

export function highlightChipsForLine(lineNum: number, root: ParentNode = document): number {
  clearChipHighlights(root);
  clearLineHighlights(root);

  const lineEl =
    root.querySelector<HTMLElement>(`#cli-line-${lineNum}`) ??
    root.querySelector<HTMLElement>(`.cli-line[data-cli-line="${lineNum}"]`);
  if (lineEl) {
    lineEl.classList.add("cli-line-cited");
  }

  const matchedLabels: string[] = [];
  for (const chip of root.querySelectorAll<HTMLElement>("[data-cite-start]")) {
    const start = parsePositiveInt(chip.getAttribute("data-cite-start"));
    const end = parsePositiveInt(chip.getAttribute("data-cite-end")) ?? start;
    if (start !== null && end !== null && lineNum >= start && lineNum <= end) {
      chip.classList.add("cite-chip-active");
      const lbl = chip.getAttribute("data-cite-label");
      if (lbl && !matchedLabels.includes(lbl)) {
        matchedLabels.push(lbl);
      }
    }
  }

  const indicator = getIndicator(root);
  if (indicator) {
    if (matchedLabels.length > 0) {
      indicator.textContent = `L${lineNum} · ${matchedLabels.join(", ")}`;
    } else {
      indicator.textContent = "";
    }
  }

  return matchedLabels.length;
}

function collectChipsForDomain(
  citations: SectionCitationsMap,
  domain: string,
): Array<{ label: string; cit: SectionCitationWire }> {
  const prefix = `${domain}:`;
  const chips: Array<{ label: string; cit: SectionCitationWire }> = [];
  const keys = Object.keys(citations).sort();

  for (const key of keys) {
    if (!key.startsWith(prefix)) continue;
    for (const cit of citations[key] ?? []) {
      chips.push({ label: key, cit });
      if (chips.length >= MAX_PROVENANCE_CHIPS) return chips;
    }
  }

  if (chips.length === 0 && Array.isArray(citations[domain])) {
    for (const cit of citations[domain].slice(0, MAX_PROVENANCE_CHIPS)) {
      chips.push({ label: domain, cit });
    }
  }
  return chips;
}

export function renderProvenanceBarForDomain(
  barEl: HTMLElement,
  citations: SectionCitationsMap,
  domain: string,
): void {
  if (domain === "rib_fib" || domain === "inferred_state") {
    barEl.style.display = "none";
    return;
  }
  barEl.style.display = "";
  barEl.setAttribute("data-provenance-domain", domain);

  const doc = barEl.ownerDocument;
  while (barEl.firstChild) {
    barEl.removeChild(barEl.firstChild);
  }

  const hdr = doc.createElement("div");
  hdr.className = "provenance-hdr";
  const title = doc.createElement("span");
  title.className = "provenance-title";
  title.textContent = "Source Config Provenance";
  const indicator = doc.createElement("span");
  indicator.id = "provenance-indicator";
  indicator.className = "provenance-indicator";
  indicator.setAttribute("aria-live", "polite");
  hdr.appendChild(title);
  hdr.appendChild(indicator);
  barEl.appendChild(hdr);

  const chips = collectChipsForDomain(citations, domain);
  if (chips.length === 0) {
    const empty = doc.createElement("div");
    empty.className = "muted";
    empty.style.fontSize = "11.5px";
    empty.textContent = `No source CLI line spans mapped for '${domain}'.`;
    barEl.appendChild(empty);
    return;
  }

  const wrap = doc.createElement("div");
  wrap.className = "provenance-chips";
  for (const { label, cit } of chips) {
    const btn = doc.createElement("button");
    btn.type = "button";
    btn.className = "cite-chip";
    btn.setAttribute("data-cite-start", String(cit.line_start));
    btn.setAttribute("data-cite-end", String(cit.line_end));
    btn.setAttribute("data-cite-label", label);
    const span = formatCitationSpan(cit.line_start, cit.line_end);
    btn.title = `Jump to ${span} in Source CLI`;
    btn.textContent = `${label} · ${span}`;
    wrap.appendChild(btn);
  }
  barEl.appendChild(wrap);
}

function readEmbeddedCitations(root: ParentNode): SectionCitationsMap | null {
  const el = root.querySelector("#studio-device-model-data");
  if (!el?.textContent) return null;
  try {
    const parsed = JSON.parse(el.textContent) as {
      section_citations?: SectionCitationsMap;
    } | null;
    if (parsed?.section_citations && typeof parsed.section_citations === "object") {
      return parsed.section_citations;
    }
  } catch {
    // Ignore malformed embedded JSON
  }
  return null;
}

export function initProvenanceJump(root: Document | HTMLElement = document): () => void {
  const onClick = (ev: Event): void => {
    const target = ev.target;
    if (!(target instanceof Element)) return;

    const chip = target.closest<HTMLElement>("[data-cite-start]");
    if (chip) {
      const start = parsePositiveInt(chip.getAttribute("data-cite-start"));
      const end = parsePositiveInt(chip.getAttribute("data-cite-end")) ?? start;
      const label = chip.getAttribute("data-cite-label") ?? "";
      if (start !== null && end !== null) {
        highlightCliRange(start, end, label, root);
      }
      return;
    }

    const cliLine = target.closest<HTMLElement>(".cli-line[data-cli-line]");
    if (cliLine) {
      const lineNum = parsePositiveInt(cliLine.getAttribute("data-cli-line"));
      if (lineNum !== null) {
        highlightChipsForLine(lineNum, root);
      }
      return;
    }

    const domainTab = target.closest<HTMLElement>("#explorer-domain-tabs [data-domain-tab]");
    if (domainTab) {
      const slug = domainTab.getAttribute("data-domain-tab");
      const bar = root.querySelector<HTMLElement>("#explorer-provenance-bar");
      const citations = readEmbeddedCitations(root);
      if (slug && bar && citations) {
        renderProvenanceBarForDomain(bar, citations, slug);
      }
    }
  };

  root.addEventListener("click", onClick);
  return () => {
    root.removeEventListener("click", onClick);
  };
}
