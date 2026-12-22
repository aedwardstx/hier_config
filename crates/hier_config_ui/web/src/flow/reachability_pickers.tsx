import { useMemo, useRef, useState } from "preact/hooks";
import type { ComposerMode, IpFamilyChoice, ReachabilityIntent } from "./types";

export const PROTOCOL_OPTIONS: readonly { value: string; label: string }[] = [
  { value: "any", label: "any" },
  { value: "tcp", label: "tcp" },
  { value: "udp", label: "udp" },
  { value: "icmp", label: "icmp" },
  { value: "icmpv6", label: "icmpv6" },
  { value: "gre", label: "gre" },
  { value: "esp", label: "esp" },
  { value: "ospf", label: "ospf" },
];

export const TCP_FLAG_OPTIONS = ["SYN", "ACK", "FIN", "RST", "PSH", "URG", "ECE", "CWR"] as const;

export const MODE_DESCRIPTIONS: Record<ComposerMode, string> = {
  trace: "Simulates one specific 5-tuple packet hop-by-hop across FIB/ECMP/ACLs/NAT/tunnels.",
  symbolic:
    "Mathematically proves reachability across all matching packet headers/ports simultaneously via ROBDDs (exhaustive, finds any counterexample).",
  control_plane_session:
    "Verifies bidirectional TCP/179 reachability, TTL/GTSM, CoPP, and BGP peer compatibility.",
  what_if:
    "Compares baseline reachability against simulated link/node failures or a staged snapshot to surface broken or newly permitted flows.",
};

export const INTENT_OPTIONS: readonly {
  value: ReachabilityIntent;
  label: string;
  description: string;
}[] = [
  {
    value: "explore",
    label: "Intent: Explore",
    description:
      "Explore: inspect forwarding path, ECMP, NAT, and policy verdicts without a pass/fail assertion.",
  },
  {
    value: "must_reach",
    label: "Intent: Must Reach",
    description: "Must Reach: assert that matching traffic is accepted end-to-end.",
  },
  {
    value: "must_isolate",
    label: "Intent: Must Isolate (Zero-Trust)",
    description:
      "Must Isolate (Zero-Trust): assert that matching traffic is blocked/dropped everywhere.",
  },
  {
    value: "session_must_establish",
    label: "Intent: Session Must Establish",
    description:
      "Session Must Establish: assert bidirectional BGP TCP/179 session establishment (reachability, TTL/GTSM, CoPP, peer compatibility).",
  },
];

export const IP_FAMILY_TOOLTIP =
  "Dual-Stack (IPv4 + IPv6) runs both IPv4 and IPv6 checks together, including NAT64/NAT46 translation paths; auto-scopes when an explicit IPv4 or IPv6 literal is entered.";

export const IP_FAMILY_OPTION_TOOLTIPS: Record<IpFamilyChoice, string> = {
  dual: IP_FAMILY_TOOLTIP,
  v4: "IPv4 Only: restrict analysis to IPv4 forwarding tables and policies.",
  v6: "IPv6 Only: restrict analysis to IPv6 forwarding tables, NDP, and policies.",
};

export const STAGE_SNAPSHOT_TOOLTIP =
  "Leave blank to diff against simulated failures on the active snapshot, or enter a staged/candidate snapshot ID to compare before vs. after a config change.";

/**
 * Validates a port specification string.
 * - Empty string is valid (omits port constraint).
 * - In concrete mode (`allowRange = false`): integer 1..=65535.
 * - In symbolic mode (`allowRange = true`): integer 1..=65535 or `start-end` range with 1 <= start <= end <= 65535.
 */
export function validatePortSpec(raw: string, allowRange: boolean): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;

  if (/^\d+$/.test(trimmed)) {
    const port = Number(trimmed);
    if (port >= 1 && port <= 65535) return null;
    return "Port must be between 1 and 65535.";
  }

  if (allowRange) {
    const rangeMatch = /^(\d+)\s*-\s*(\d+)$/.exec(trimmed);
    if (rangeMatch) {
      const start = Number(rangeMatch[1]);
      const end = Number(rangeMatch[2]);
      if (start >= 1 && end <= 65535 && start <= end) return null;
      return "Port range must be within 1–65535 with start ≤ end.";
    }
    return "Use a port (1–65535) or range (e.g. 8000-8080).";
  }

  return "Port must be an integer between 1 and 65535.";
}

export interface TcpFlagsPickerProps {
  selected: readonly string[];
  onToggle: (flag: string) => void;
}

export function TcpFlagsPicker({ selected, onToggle }: TcpFlagsPickerProps) {
  return (
    <fieldset
      class="reach-mini-field"
      style="flex:2 1 260px;border:none;padding:0;margin:0;"
      data-testid="reach-tcp-flags-group"
      aria-label="TCP Flags"
    >
      <legend style="padding:0;font-size:11px;font-weight:600;color:var(--text-2);">
        TCP Flags
      </legend>
      <div style="display:flex;flex-wrap:wrap;gap:4px;margin-top:3px;">
        {TCP_FLAG_OPTIONS.map((flag) => {
          const active = selected.includes(flag);
          return (
            <button
              key={flag}
              type="button"
              data-testid={`reach-tcp-flag-${flag}`}
              aria-pressed={active}
              class={active ? "proto-chip active-preset mono" : "proto-chip mono"}
              style="padding:2px 7px;font-size:10.5px;line-height:1.3;"
              onClick={() => onToggle(flag)}
            >
              {flag}
            </button>
          );
        })}
      </div>
    </fieldset>
  );
}

export interface DeviceTypeaheadPickerProps {
  items: readonly string[];
  selected: readonly string[];
  placeholder: string;
  ariaLabel: string;
  testIdPrefix: string;
  title?: string;
  width?: string;
  highlighted?: boolean;
  maxSuggestions?: number;
  onAdd: (value: string) => void;
}

/**
 * Scale-safe searchable typeahead combobox for 500–5,000+ devices.
 * Filters client-side, renders at most `maxSuggestions` (default 25) options,
 * supports keyboard Up/Down/Enter/Escape + click selection, and displays a
 * truncation notice when more matches exist.
 */
export function DeviceTypeaheadPicker({
  items,
  selected,
  placeholder,
  ariaLabel,
  testIdPrefix,
  title,
  width = "168px",
  highlighted = false,
  maxSuggestions = 25,
  onAdd,
}: DeviceTypeaheadPickerProps) {
  const [query, setQuery] = useState<string>("");
  const [open, setOpen] = useState<boolean>(false);
  const [activeIndex, setActiveIndex] = useState<number>(-1);
  const containerRef = useRef<HTMLSpanElement | null>(null);

  const selectedSet = useMemo(() => new Set(selected), [selected]);

  const { visibleMatches, totalMatches } = useMemo(() => {
    const q = query.trim().toLowerCase();
    const matched: string[] = [];
    for (let i = 0; i < items.length; i += 1) {
      const item = items[i];
      if (!item || selectedSet.has(item)) continue;
      if (!q || item.toLowerCase().includes(q)) {
        matched.push(item);
      }
    }
    return {
      visibleMatches: matched.slice(0, maxSuggestions),
      totalMatches: matched.length,
    };
  }, [items, selectedSet, query, maxSuggestions]);

  const commitValue = (val: string) => {
    const trimmed = val.trim();
    if (!trimmed) return;
    onAdd(trimmed);
    setQuery("");
    setActiveIndex(-1);
    setOpen(false);
  };

  const listboxId = `${testIdPrefix}-listbox`;
  const isDropdownVisible = open && visibleMatches.length > 0;

  return (
    <span
      ref={containerRef}
      class="reach-inline-adder"
      title={title}
      data-testid={`${testIdPrefix}-picker`}
      data-highlighted={highlighted ? "true" : "false"}
      style="position:relative;display:inline-flex;align-items:center;"
    >
      <input
        type="text"
        role="combobox"
        aria-label={ariaLabel}
        aria-expanded={isDropdownVisible}
        aria-autocomplete="list"
        aria-controls={listboxId}
        class="mono"
        data-testid={`${testIdPrefix}-input`}
        value={query}
        placeholder={placeholder}
        style={
          highlighted
            ? `width:${width};padding:4px 8px;font-size:11.5px;border:1.5px solid var(--accent);background:var(--accent-soft);`
            : `width:${width};padding:4px 8px;font-size:11.5px;`
        }
        onFocus={() => {
          setOpen(true);
          setActiveIndex(-1);
        }}
        onBlur={() => {
          setOpen(false);
          setActiveIndex(-1);
        }}
        onInput={(e) => {
          setQuery((e.currentTarget as HTMLInputElement).value);
          setOpen(true);
          setActiveIndex(0);
        }}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown") {
            e.preventDefault();
            if (!open) {
              setOpen(true);
              setActiveIndex(0);
            } else if (visibleMatches.length > 0) {
              setActiveIndex((prev) => (prev + 1) % visibleMatches.length);
            }
          } else if (e.key === "ArrowUp") {
            e.preventDefault();
            if (open && visibleMatches.length > 0) {
              setActiveIndex((prev) => (prev <= 0 ? visibleMatches.length - 1 : prev - 1));
            }
          } else if (e.key === "Escape") {
            if (open) {
              e.preventDefault();
              setOpen(false);
              setActiveIndex(-1);
            }
          } else if (e.key === "Enter") {
            e.preventDefault();
            if (isDropdownVisible && activeIndex >= 0 && activeIndex < visibleMatches.length) {
              const chosen = visibleMatches[activeIndex];
              if (chosen) commitValue(chosen);
            } else if (query.trim()) {
              commitValue(query);
            }
          }
        }}
      />

      {isDropdownVisible ? (
        <div
          id={listboxId}
          role="listbox"
          data-testid={`${testIdPrefix}-dropdown`}
          style="position:absolute;top:100%;left:0;z-index:40;min-width:220px;max-height:240px;overflow-y:auto;margin-top:3px;padding:4px;border-radius:var(--radius-sm);background:var(--surface);border:1px solid var(--border);box-shadow:0 8px 20px rgba(0,0,0,0.28);display:flex;flex-direction:column;gap:2px;"
        >
          {visibleMatches.map((item, idx) => {
            const isActive = idx === activeIndex;
            return (
              <button
                key={item}
                type="button"
                role="option"
                aria-selected={isActive}
                data-testid={`${testIdPrefix}-option`}
                class="mono"
                style={
                  isActive
                    ? "text-align:left;padding:4px 8px;font-size:11.5px;border:none;border-radius:4px;cursor:pointer;background:var(--accent-soft);color:var(--accent);"
                    : "text-align:left;padding:4px 8px;font-size:11.5px;border:none;border-radius:4px;cursor:pointer;background:transparent;color:var(--text-1);"
                }
                onMouseDown={(e) => {
                  e.preventDefault();
                  commitValue(item);
                }}
              >
                {item}
              </button>
            );
          })}
          {totalMatches > maxSuggestions ? (
            <div
              data-testid={`${testIdPrefix}-truncated`}
              class="muted"
              style="padding:4px 8px;font-size:10.5px;border-top:1px solid var(--border);margin-top:2px;"
            >
              Showing {maxSuggestions} of {totalMatches} matches
            </div>
          ) : null}
        </div>
      ) : null}
    </span>
  );
}
