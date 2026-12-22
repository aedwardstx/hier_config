import type { ResolveEndpointResponse } from "./types";

export type EndpointSpecKind =
  | "empty"
  | "ipv4"
  | "cidr_v4"
  | "ipv6"
  | "cidr_v6"
  | "ipv6_link_local"
  | "vrf"
  | "node_interface"
  | "role"
  | "regex_or_glob"
  | "hostname";

export interface ParsedEndpointSpec {
  raw: string;
  kind: EndpointSpecKind;
  badgeLabel: string;
  address?: string;
  scopeInterface?: string;
  scopeNode?: string;
  vrf?: string;
  unscopedLinkLocal?: boolean;
}

const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const CIDR_V4_RE = /^(?:\d{1,3}\.){3}\d{1,3}\/\d{1,2}$/;

/**
 * Classifies an engineer-friendly omnibox specifier (`10.42.10.25`, `2001:db8::1/64`,
 * `fe80::1%Ethernet1@rtr1`, `@vrf:CDE`, `rtr1[Ethernet1]`, `^dc-pci-.*`, hostname).
 */
export function classifyEndpointInput(input: string): ParsedEndpointSpec {
  const raw = input.trim();
  if (!raw) {
    return { raw: "", kind: "empty", badgeLabel: "Endpoint" };
  }

  // @vrf:CDE or @vrf(PCI)
  const vrfColon = /^@vrf:(.+)$/i.exec(raw);
  if (vrfColon?.[1]) {
    const vrf = vrfColon[1].trim();
    return { raw, kind: "vrf", badgeLabel: `VRF ${vrf}`, vrf };
  }
  const vrfParen = /^@vrf\(([^)]+)\)$/i.exec(raw);
  if (vrfParen?.[1]) {
    const vrf = vrfParen[1].trim();
    return { raw, kind: "vrf", badgeLabel: `VRF ${vrf}`, vrf };
  }

  // role:firewall
  if (/^role:/i.test(raw)) {
    return { raw, kind: "role", badgeLabel: raw };
  }

  // node[iface]
  const nodeIface = /^([^[\]\s]+)\[([^[\]]+)\]$/.exec(raw);
  if (nodeIface?.[1] && nodeIface[2]) {
    return {
      raw,
      kind: "node_interface",
      badgeLabel: `${nodeIface[1]} · ${nodeIface[2]}`,
      scopeNode: nodeIface[1],
      scopeInterface: nodeIface[2],
    };
  }

  // IPv6 Link-Local fe80::...[%iface[@node]]
  if (/^fe80:/i.test(raw)) {
    const pctIdx = raw.indexOf("%");
    if (pctIdx >= 0) {
      const addr = raw.slice(0, pctIdx);
      const zonePart = raw.slice(pctIdx + 1);
      const atIdx = zonePart.indexOf("@");
      const scopeInterface = atIdx >= 0 ? zonePart.slice(0, atIdx) : zonePart;
      const scopeNode = atIdx >= 0 ? zonePart.slice(atIdx + 1) : undefined;
      return {
        raw,
        kind: "ipv6_link_local",
        badgeLabel: scopeNode
          ? `IPv6 LL %${scopeInterface}@${scopeNode}`
          : `IPv6 LL %${scopeInterface}`,
        address: addr,
        scopeInterface,
        ...(scopeNode ? { scopeNode } : {}),
      };
    }
    return {
      raw,
      kind: "ipv6_link_local",
      badgeLabel: "IPv6 Link-Local (needs %iface)",
      address: raw,
      unscopedLinkLocal: true,
    };
  }

  if (IPV4_RE.test(raw)) {
    return { raw, kind: "ipv4", badgeLabel: "IPv4 Host", address: raw };
  }
  if (CIDR_V4_RE.test(raw)) {
    return { raw, kind: "cidr_v4", badgeLabel: "IPv4 Subnet", address: raw };
  }
  if (raw.includes(":")) {
    if (raw.includes("/")) {
      return { raw, kind: "cidr_v6", badgeLabel: "IPv6 Prefix", address: raw };
    }
    return { raw, kind: "ipv6", badgeLabel: "IPv6 Host", address: raw };
  }
  if (/[*+?^$|()\\]/.test(raw)) {
    return { raw, kind: "regex_or_glob", badgeLabel: "Cohort Pattern" };
  }
  return { raw, kind: "hostname", badgeLabel: "Device", scopeNode: raw };
}

export interface LocalNodeSummary {
  id: string;
  label?: string;
  role?: string;
  metadata?: Record<string, string>;
}

/**
 * Instant client-side fallback endpoint resolver using embedded `VisualGraph` metadata
 * when offline or before `/reachability/resolve-endpoint` returns.
 */
export function resolveEndpointLocalFallback(
  spec: string,
  nodes: readonly LocalNodeSummary[],
): ResolveEndpointResponse {
  const parsed = classifyEndpointInput(spec);
  const resolved: ResolveEndpointResponse["resolved"] = [];
  const familySet = new Set<"ipv4" | "ipv6">();
  const ambiguities: string[] = [];

  if (parsed.unscopedLinkLocal) {
    ambiguities.push(
      "IPv6 link-local (fe80::/10) is interface-scoped; append %Interface or %Interface@device.",
    );
  }

  const pushNode = (n: LocalNodeSummary, matchedIp?: string) => {
    const rawIps = (n.metadata?.ips ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const ipv4 = rawIps.filter((ip) => !ip.includes(":"));
    const ipv6 = rawIps.filter((ip) => ip.includes(":"));
    if (ipv4.length > 0 || (matchedIp && !matchedIp.includes(":"))) familySet.add("ipv4");
    if (ipv6.length > 0 || matchedIp?.includes(":")) familySet.add("ipv6");
    const vrfs = (n.metadata?.vrf_list ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    resolved.push({
      node: n.id,
      ...(vrfs[0] ? { vrf: vrfs[0] } : {}),
      ...(parsed.scopeInterface ? { interface: parsed.scopeInterface } : {}),
      ...(ipv4.length > 0 ? { ipv4 } : {}),
      ...(ipv6.length > 0 ? { ipv6 } : {}),
    });
  };

  if (parsed.kind === "hostname" || parsed.kind === "node_interface") {
    const target = parsed.scopeNode ?? parsed.raw;
    const exact = nodes.find((n) => n.id.toLowerCase() === target.toLowerCase());
    if (exact) pushNode(exact);
  } else if (
    parsed.kind === "ipv4" ||
    parsed.kind === "ipv6" ||
    parsed.kind === "ipv6_link_local"
  ) {
    const needle = (parsed.address ?? parsed.raw).toLowerCase();
    if (needle.includes(":")) familySet.add("ipv6");
    else familySet.add("ipv4");
    for (const n of nodes) {
      const ips = (n.metadata?.ips ?? "").toLowerCase();
      if (ips.includes(needle)) pushNode(n, needle);
    }
  } else if (parsed.kind === "vrf" && parsed.vrf) {
    const vrfNeedle = parsed.vrf.toLowerCase();
    for (const n of nodes) {
      const vrfs = (n.metadata?.vrf_list ?? "").toLowerCase();
      if (vrfs.includes(vrfNeedle)) pushNode(n);
    }
  } else if (parsed.kind === "regex_or_glob") {
    const pat =
      !parsed.raw.startsWith("^") && parsed.raw.includes("*") && !parsed.raw.includes(".*")
        ? `^${parsed.raw.replace(/\./g, "\\.").replace(/\*/g, ".*")}$`
        : parsed.raw;
    try {
      const re = new RegExp(pat, "i");
      for (const n of nodes) {
        if (re.test(n.id)) pushNode(n);
      }
    } catch {
      // Invalid regex while user is mid-keystroke
    }
  }

  return {
    spec: parsed.raw,
    resolved: resolved.slice(0, 12),
    ip_families: [...familySet],
    ambiguities,
  };
}

/**
 * Calls `POST /api/v1/snapshots/{id}/reachability/resolve-endpoint` with fallback to
 * local `VisualGraph` metadata so omnibox pills always respond cleanly.
 */
export async function fetchResolvedEndpoint(
  snapshotId: string,
  spec: string,
  role: "src" | "dst",
  localNodes: readonly LocalNodeSummary[],
  signal?: AbortSignal,
): Promise<ResolveEndpointResponse> {
  const trimmed = spec.trim();
  if (!(trimmed && snapshotId)) {
    return { spec: trimmed, resolved: [], ip_families: [], ambiguities: [] };
  }
  try {
    const res = await fetch(
      `/api/v1/snapshots/${encodeURIComponent(snapshotId)}/reachability/resolve-endpoint`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ spec: trimmed, role }),
        ...(signal ? { signal } : {}),
      },
    );
    if (res.ok) {
      return (await res.json()) as ResolveEndpointResponse;
    }
  } catch {
    // Fall back to local graph metadata resolution
  }
  return resolveEndpointLocalFallback(trimmed, localNodes);
}
