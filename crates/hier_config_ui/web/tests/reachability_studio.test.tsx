import { afterEach, beforeEach, describe, expect, it } from "bun:test";
import { cleanup, fireEvent, render, waitFor } from "@testing-library/preact";
import { GraphBuffer } from "../src/canvas/graph_store";
import { classifyEndpointInput, resolveEndpointLocalFallback } from "../src/flow/endpoint_omnibox";
import { HopDecisionCard, HopTimelineInspector } from "../src/flow/hop_inspector";
import { buildAnalyzeDag, renderPathsOnCanvas2D, renderPathsOnSvg } from "../src/flow/path_viz";
import { ReachabilityStudio } from "../src/flow/ReachabilityStudio";
import {
  AssertionDiagnosisCard,
  buildAssertionSnippet,
  SymbolicExplorer,
} from "../src/flow/symbolic_explorer";
import { type ReachabilityAnalyzeResponse, SERVICE_PRESETS } from "../src/flow/types";
import { studioSignals } from "../src/state/signals";

describe("Phase 4 Reachability Studio UI — Omnibox, Dual-Canvas, 6-Field Hop Inspector, Matrix & Root-Cause Assertions", () => {
  const graph = new GraphBuffer({
    nodes: [
      {
        id: "pe-west-01",
        label: "pe-west-01",
        role: "router",
        x: 80,
        y: 120,
        width: 48,
        metadata: {
          ips: "10.1.0.1/30, 2001:db8:1::1/64",
          vrf_list: "CORP, default",
          bgp_as: "65001",
        },
      },
      { id: "p-core-01", label: "p-core-01", role: "router", x: 260, y: 80, width: 48 },
      { id: "fw-asym-02", label: "fw-asym-02", role: "firewall", x: 260, y: 210, width: 48 },
      {
        id: "cohort:pe-east",
        label: "pe-east",
        kind: "folded_cohort",
        member_count: 12,
        members: ["pe-east-01", "pe-east-02"],
        x: 460,
        y: 120,
        width: 56,
      },
    ],
    edges: [
      { id: "e1", source: "pe-west-01", target: "p-core-01", protocol: "l3", status: "up" },
      { id: "e2", source: "p-core-01", target: "cohort:pe-east", protocol: "l3", status: "up" },
    ],
  });

  it("classifies IPv4, IPv6, fe80::%iface link-local, CIDRs, @vrf, regex/globs, and exposes all 8 service presets", () => {
    expect(classifyEndpointInput("10.42.10.25").kind).toBe("ipv4");
    expect(classifyEndpointInput("10.17.19.0/24").kind).toBe("cidr_v4");
    expect(classifyEndpointInput("2001:db8:42::25").kind).toBe("ipv6");
    expect(classifyEndpointInput("fe80::1%Ethernet1@pe-west-01")).toMatchObject({
      kind: "ipv6_link_local",
      scopeInterface: "Ethernet1",
      scopeNode: "pe-west-01",
    });
    expect(classifyEndpointInput("@vrf:CDE")).toMatchObject({ kind: "vrf", vrf: "CDE" });
    expect(classifyEndpointInput("^dc-pci-.*").kind).toBe("regex_or_glob");
    expect(classifyEndpointInput("pe-west-01[Ethernet1]")).toMatchObject({
      kind: "node_interface",
      scopeNode: "pe-west-01",
      scopeInterface: "Ethernet1",
    });

    const localResolved = resolveEndpointLocalFallback("pe-west-01", [
      {
        id: "pe-west-01",
        metadata: { ips: "10.1.0.1/30, 2001:db8:1::1/64", vrf_list: "CORP" },
      },
    ]);
    expect(localResolved.ip_families).toEqual(["ipv4", "ipv6"]);

    const presetLabels = SERVICE_PRESETS.map((p) => p.label);
    expect(presetLabels).toEqual([
      "HTTPS 443",
      "SSH 22",
      "DNS 53",
      "ICMPv4/v6 Ping",
      "ICMPv6 PMTUD",
      "BGP TCP/179",
      "Voice DSCP EF",
      "Any IPv4+IPv6",
    ]);
  });

  it("renders unified ReachabilityStudio composer with 4 modes, BGP peer picker, custom headers, waypoints, and Alt+Click severed badges", () => {
    const { container, getByTestId } = render(
      <ReachabilityStudio
        snapshotId="scenario:tri_domain_reference_network"
        lens="l3_routing"
        devices={["pe-west-01", "p-core-01", "pe-east-02"]}
        initialSeveredNodes={["p-core-01"]}
      />,
    );

    const text = container.textContent ?? "";
    expect(text).toContain("Concrete Packet Trace");
    expect(text).toContain("Symbolic All-Packets Proof");
    expect(text).toContain("Control-Plane Session Check (BGP)");
    expect(text).toContain("Failure / What-If Diff");
    expect(text).toContain("Bidirectional Return");
    expect(text).toContain("Bypass ACLs/Firewalls");
    expect(text).toContain("p-core-01");

    // Expand custom header controls
    fireEvent.click(getByTestId("reach-toggle-custom-headers"));
    expect(container.querySelector('[data-testid="reach-mpls-labels-input"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="reach-packet-size-input"]')).not.toBeNull();

    // Switch to Control-Plane Session Check (BGP) mode
    fireEvent.click(getByTestId("reach-mode-control_plane_session"));
    expect(container.textContent ?? "").toContain("Hypothetical or Configured BGP Peer");
  });

  it("builds dual-canvas DAG with solid forward ECMP + dashed cyan/rose asymmetric return + MPLS/SRv6/NAT64/MTU/CoPP badges", () => {
    const resp: ReachabilityAnalyzeResponse = {
      mode: "trace",
      accepted: true,
      epistemic_verdict: "conditional",
      dual_stack: {
        ipv4_verdict: "blocked",
        ipv6_verdict: "permitted",
        policy_drift: true,
        summary: "IPv4 blocked by CORP_IN while IPv6 permitted",
      },
      forward_traces: [
        {
          disposition: "ACCEPTED",
          hops: [
            {
              node: "pe-west-01",
              vrf: "CORP",
              ingress_interface: "GigabitEthernet0/0",
              egress_interface: "Ethernet1",
              zone_in: "TRUST",
              ttl: 64,
              matched_prefix: "2001:db8:2::/64",
              route_protocol: "vpnv6",
              ecmp_index: 1,
              ecmp_total: 2,
              mpls_labels: [16004, 24055],
              mpls_action: "PUSH [16004, 24055]",
              security_verdict: "PERMIT",
              mtu_ok: true,
              wire_packet_bytes: 1508,
              effective_mtu: 9216,
              epistemic_verdict: "proven",
            },
            {
              node: "p-core-01",
              ingress_interface: "Ethernet1",
              egress_interface: "Ethernet2",
              ttl: 63,
              mpls_labels: [16009, 24055],
              mpls_action: "SWAP 16004→16009",
              srv6_sids: ["fbb0:0100::"],
              security_verdict: "MPLS_BYPASSED",
              nat_pre: "2001:db8:64:ff9b::c633:640a",
              nat_post: "198.51.100.10",
              mtu_ok: false,
              wire_packet_bytes: 1516,
              effective_mtu: 1500,
              epistemic_verdict: "conditional",
            },
            {
              node: "pe-east-02",
              ingress_interface: "Ethernet2",
              mpls_action: "POP PHP",
              security_verdict: "COPP_DROP",
              acl_name: "PROTECT_RE",
              acl_line: "seq 30 deny tcp any any eq 179",
              disposition: "DENIED_IN",
            },
          ],
        },
      ],
      return_traces: [
        {
          disposition: "ASYMMETRIC_FIREWALL_DROP",
          hops: [
            { node: "pe-east-02", egress_interface: "Ethernet9" },
            {
              node: "fw-asym-02",
              ingress_interface: "Ethernet1",
              security_verdict: "DENY",
              acl_name: "ASYM_STATE_DROP",
              disposition: "ASYMMETRIC_FIREWALL_DROP",
            },
          ],
        },
      ],
      asymmetric_return: true,
    };

    const dag = buildAnalyzeDag(resp, graph, ["p-core-01"], ["e1"]);
    expect(dag.asymmetricReturn).toBe(true);
    expect(dag.asymmetricNodes).toContain("fw-asym-02");
    expect(dag.returnSegments.length).toBe(1);
    expect(dag.returnSegments[0]?.isAsymmetric).toBe(true);
    expect(dag.transformBadges.some((b) => b.text.includes("PUSH [16004, 24055]"))).toBe(true);
    expect(dag.transformBadges.some((b) => b.text.includes("SWAP"))).toBe(true);
    expect(dag.transformBadges.some((b) => b.text.includes("uSID fbb0:0100::"))).toBe(true);
    expect(dag.transformBadges.some((b) => b.text.includes("NAT64"))).toBe(true);
    expect(dag.transformBadges.some((b) => b.text.includes("1516B > 1500B"))).toBe(true);
    expect(dag.hasFoldedHops).toBe(true);

    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    renderPathsOnSvg(svg, dag, graph);
    expect(svg.querySelectorAll('[data-direction="return"]').length).toBe(1);
    expect(svg.querySelectorAll("[data-severed-node]").length).toBe(1);

    const dashCalls: number[][] = [];
    const mockCtx = {
      save: () => {},
      restore: () => {},
      beginPath: () => {},
      moveTo: () => {},
      lineTo: () => {},
      quadraticCurveTo: () => {},
      stroke: () => {},
      setLineDash: (d: number[]) => dashCalls.push(d),
      arc: () => {},
      fill: () => {},
      fillText: () => {},
      measureText: (s: string) => ({ width: s.length * 6 }),
      roundRect: () => {},
      fillRect: () => {},
      strokeRect: () => {},
      strokeStyle: "",
      fillStyle: "",
      lineWidth: 1,
      textAlign: "center",
      textBaseline: "middle",
      font: "",
    } as unknown as CanvasRenderingContext2D;
    renderPathsOnCanvas2D(mockCtx, dag, graph, 0.5);
    expect(dashCalls.some((d) => d.length === 2)).toBe(true);

    // Verify 6-field HopDecisionCard + BGP Session Checklist rendering
    const secondHop = resp.forward_traces?.[0]?.hops?.[1];
    expect(secondHop).toBeDefined();
    if (!secondHop) throw new Error("expected second forward hop");
    const hopRender = render(<HopDecisionCard hop={secondHop} hopNumber={2} />);
    const hopTxt = hopRender.container.textContent ?? "";
    expect(hopTxt).toContain("MPLS-BYPASSED");
    expect(hopTxt).toContain("1516B > 1500B");
    expect(hopTxt).toContain("NAT64");
    expect(hopTxt).toContain("uSID fbb0:0100::");

    const sessionRender = render(
      <HopTimelineInspector
        response={{
          ...resp,
          mode: "control_plane_session",
          session_check: {
            established: false,
            checks: [
              { name: "ASN & AF Match", passed: true, detail: "AS 65001 ↔ AS 65002 ipv4-unicast" },
              {
                name: "Local/Remote CoPP & lo0 Filter",
                passed: false,
                detail: "Dropped by lo0 PROTECT_RE seq 30",
              },
            ],
          },
        }}
        snapshotId="snap1"
        lens="l3_routing"
      />,
    );
    const sessTxt = sessionRender.container.textContent ?? "";
    expect(sessTxt).toContain("Policy Drift");
    expect(sessTxt).toContain("ASN & AF Match");
    expect(sessTxt).toContain("Dropped by lo0 PROTECT_RE seq 30");
  });

  it("renders Cohort Matrix, Header-Cube Explorer with Trace Witness, Save-as-Assertion, and AssertionFailureDiagnosis card", () => {
    let witnessedCubeIdx = -1;
    const sym = render(
      <SymbolicExplorer
        response={{
          mode: "symbolic",
          accepted: false,
          epistemic_verdict: "proven",
          matrix: [
            {
              src_group: "PCI-CDE",
              dst_group: "Guest_WiFi",
              verdict: "blocked",
              ipv4_verdict: "blocked",
              ipv6_verdict: "permitted",
              summary: "IPv6 leaked on port 443",
            },
          ],
          header_cubes: [
            {
              action: "Accepted",
              ip_version: "ipv6",
              protocol: "tcp",
              src_ips: "2001:db8:10::/64",
              dst_ips: "2001:db8:99::/64",
              ports: "443, 8443",
              witness: {
                src_node: "pci-leaf-1",
                src_ip: "2001:db8:10::5",
                dst_ip: "2001:db8:99::10",
                protocol: "tcp",
                dst_port: 443,
              },
            },
            {
              action: "Denied",
              ip_version: "ipv4",
              protocol: "any",
              ports: "all",
              blocked_by: "ACL CORP_IN seq 20",
            },
          ],
        }}
        request={{
          mode: "symbolic",
          src: "PCI-CDE",
          dst: "Guest_WiFi",
          intent: "must_isolate",
        }}
        onTraceWitness={(_w, idx) => {
          witnessedCubeIdx = idx;
        }}
      />,
    );
    const symTxt = sym.container.textContent ?? "";
    expect(symTxt).toContain("PCI-CDE");
    expect(symTxt).toContain("Guest_WiFi");
    expect(symTxt).toContain("443, 8443");
    expect(symTxt).toContain("ACL CORP_IN seq 20");

    const traceBtn = sym.container.querySelector(
      '[data-testid="trace-witness-btn-0"]',
    ) as HTMLElement;
    expect(traceBtn).not.toBeNull();
    fireEvent.click(traceBtn);
    expect(witnessedCubeIdx).toBe(0);

    const snippet = buildAssertionSnippet({
      mode: "symbolic",
      src: "PCI-CDE",
      dst: "Guest_WiFi",
      intent: "must_isolate",
      bidirectional: true,
    });
    expect(snippet.assertions[0]?.name).toContain("PCI-CDE");

    let replayed = false;
    const diagRender = render(
      <AssertionDiagnosisCard
        diagnosis={{
          failure_kind: "BLOCKED_BY_COPP_OR_LO0",
          blame: {
            device: "dc-prod-01",
            interface: "Loopback0",
            vrf: "default",
            rule_name: "PROTECT_RE",
            rule_seq: "30",
            line: 142,
          },
          zero_row_stage: {
            stage: "adjacency_obstructed",
            explanation:
              "2 BGP neighbors configured on dc-prod-*, 0 ESTABLISHED: blocked by lo0 ACL PROTECT_RE seq 30",
          },
          witness: {
            src_node: "dc-prod-01",
            src_ip: "10.0.0.1",
            dst_ip: "10.0.0.2",
            protocol: "tcp",
            dst_port: 179,
          },
          citations: [
            {
              device: "dc-prod-01",
              source_file: "configs/dc-prod-01.cfg",
              line_start: 140,
              line_end: 143,
              stanza: "ip access-list extended PROTECT_RE\n 30 deny tcp any any eq bgp",
            },
          ],
        }}
        onReplayWitness={() => {
          replayed = true;
        }}
      />,
    );
    const diagTxt = diagRender.container.textContent ?? "";
    expect(diagTxt).toContain("BLOCKED_BY_COPP_OR_LO0");
    expect(diagTxt).toContain("dc-prod-01");
    expect(diagTxt).toContain("PROTECT_RE");
    expect(diagTxt).toContain("2 BGP neighbors configured");
    expect(diagTxt).toContain("dc-prod-01.cfg:L140-L143");
    expect(diagTxt).toContain("30 deny tcp any any eq bgp");
    fireEvent.click(diagRender.getByTestId("replay-witness-canvas-btn"));
    expect(replayed).toBe(true);
  });
});

describe("ReachabilityStudio collapsible default & auto-expand triggers", () => {
  beforeEach(() => {
    cleanup();
  });

  afterEach(() => {
    cleanup();
    studioSignals.tracePickSource.value = null;
    studioSignals.tracePickTarget.value = null;
    studioSignals.severedNodes.value = [];
    studioSignals.severedEdges.value = [];
    studioSignals.activeAnalyzeResponse.value = null;
    window.location.href = "http://localhost/";
  });

  it("renders collapsed by default when no URL params or initial triggers are present, and toggles open/closed", () => {
    const { container, getByTestId } = render(
      <ReachabilityStudio
        snapshotId="scenario:tri_domain_reference_network"
        lens="l3_routing"
        devices={["pe-west-01", "p-core-01"]}
      />,
    );

    const toggle = getByTestId("reach-studio-toggle");
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(toggle.getAttribute("aria-controls")).toBe("reach-studio-body");
    expect(container.querySelector('[data-testid="reach-src-omnibox"]')).toBeNull();
    expect(container.textContent ?? "").toContain("Path Tracing & Verification");

    // Expand via toggle button
    fireEvent.click(toggle);
    const collapseBtn = getByTestId("reach-studio-toggle");
    expect(collapseBtn.getAttribute("aria-expanded")).toBe("true");
    expect(container.querySelector('[data-testid="reach-studio-body"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="reach-src-omnibox"]')).not.toBeNull();
    expect(container.textContent ?? "").toContain("Concrete Packet Trace");

    // Collapse back via Hide button
    fireEvent.click(collapseBtn);
    expect(getByTestId("reach-studio-toggle").getAttribute("aria-expanded")).toBe("false");
    expect(container.querySelector('[data-testid="reach-src-omnibox"]')).toBeNull();
  });

  it("auto-expands on Shift+Click source/dest signals, Alt+Click simulate-down, and custom reachability:open event", async () => {
    const { container, getByTestId } = render(
      <ReachabilityStudio
        snapshotId="scenario:tri_domain_reference_network"
        lens="l3_routing"
        devices={["pe-west-01", "p-core-01", "pe-east-02"]}
      />,
    );
    expect(getByTestId("reach-studio-toggle").getAttribute("aria-expanded")).toBe("false");

    // Shift+Click source node
    studioSignals.tracePickSource.value = "pe-west-01";
    await waitFor(() => {
      expect(getByTestId("reach-studio-toggle").getAttribute("aria-expanded")).toBe("true");
    });
    const srcInput = container.querySelector(
      '[data-testid="reach-src-omnibox"]',
    ) as HTMLInputElement | null;
    expect(srcInput?.value).toBe("pe-west-01");

    // Collapse manually, then trigger Alt+Click simulate-down
    fireEvent.click(getByTestId("reach-studio-toggle"));
    expect(getByTestId("reach-studio-toggle").getAttribute("aria-expanded")).toBe("false");
    studioSignals.severedNodes.value = ["p-core-01"];
    await waitFor(() => {
      expect(getByTestId("reach-studio-toggle").getAttribute("aria-expanded")).toBe("true");
    });
    expect(container.textContent ?? "").toContain("p-core-01");

    // Collapse manually, then dispatch custom reachability:open event
    fireEvent.click(getByTestId("reach-studio-toggle"));
    expect(getByTestId("reach-studio-toggle").getAttribute("aria-expanded")).toBe("false");
    window.dispatchEvent(
      new CustomEvent("reachability:open", {
        detail: { dst: "pe-east-02", mode: "symbolic" },
      }),
    );
    await waitFor(() => {
      expect(getByTestId("reach-studio-toggle").getAttribute("aria-expanded")).toBe("true");
    });
    const dstInput = container.querySelector(
      '[data-testid="reach-dst-omnibox"]',
    ) as HTMLInputElement | null;
    expect(dstInput?.value).toBe("pe-east-02");
  });

  it("auto-expands when URL query parameters or initialSrc/initialDst specify a trace", () => {
    window.location.href = "http://localhost/?snapshot=s1&tab=topology&trace_src=pe-west-01";
    const { container, getByTestId } = render(
      <ReachabilityStudio
        snapshotId="scenario:tri_domain_reference_network"
        lens="l3_routing"
        devices={["pe-west-01", "p-core-01"]}
      />,
    );
    expect(getByTestId("reach-studio-toggle").getAttribute("aria-expanded")).toBe("true");
    expect(container.querySelector('[data-testid="reach-src-omnibox"]')).not.toBeNull();
  });
});

describe("ReachabilityStudio UX overhaul — modes, structured headers, preset exclusivity, tooltips & scale-safe pickers", () => {
  beforeEach(() => {
    cleanup();
  });

  afterEach(() => {
    cleanup();
    studioSignals.tracePickSource.value = null;
    studioSignals.tracePickTarget.value = null;
    studioSignals.severedNodes.value = [];
    studioSignals.severedEdges.value = [];
    studioSignals.activeAnalyzeResponse.value = null;
  });

  it("adapts controls across all 4 modes and provides clear tooltips + inline mode hints", () => {
    const { container, getByTestId } = render(
      <ReachabilityStudio
        snapshotId="snap-ux"
        lens="l3_routing"
        devices={["pe-west-01", "p-core-01", "pe-east-02"]}
        initialSrc="pe-west-01"
      />,
    );

    // 1) Tooltips on all 4 mode tabs, IP Family, and Intent selects
    expect(getByTestId("reach-mode-trace").getAttribute("title")).toContain("5-tuple packet");
    expect(getByTestId("reach-mode-symbolic").getAttribute("title")).toContain("ROBDDs");
    expect(getByTestId("reach-mode-control_plane_session").getAttribute("title")).toContain(
      "TCP/179",
    );
    expect(getByTestId("reach-mode-what_if").getAttribute("title")).toContain("staged snapshot");

    const ipSelect = getByTestId("reach-ip-family-select") as HTMLSelectElement;
    expect(ipSelect.getAttribute("title")).toContain("Dual-Stack (IPv4 + IPv6)");
    expect(ipSelect.getAttribute("title")).toContain("NAT64/NAT46");

    const intentSelect = getByTestId("reach-intent-select") as HTMLSelectElement;
    expect(intentSelect.getAttribute("title")).toContain("Explore");

    // Concrete Packet Trace: full presets + concrete knobs visible
    expect(getByTestId("reach-mode-hint").textContent ?? "").toContain("5-tuple packet");
    expect(container.querySelector('[data-testid="reach-preset-https"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="reach-ipv6-pmtud-toggle"]')).not.toBeNull();
    fireEvent.click(getByTestId("reach-toggle-custom-headers"));
    expect(container.querySelector('[data-testid="reach-packet-size-input"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="reach-df-bit-toggle"]')).not.toBeNull();

    // 2) Symbolic All-Packets Proof: hides single-packet concrete knobs
    fireEvent.click(getByTestId("reach-mode-symbolic"));
    expect(getByTestId("reach-mode-hint").textContent ?? "").toContain("ROBDDs");
    expect(container.querySelector('[data-testid="reach-packet-size-input"]')).toBeNull();
    expect(container.querySelector('[data-testid="reach-df-bit-toggle"]')).toBeNull();
    expect(container.querySelector('[data-testid="reach-ipv6-pmtud-toggle"]')).toBeNull();
    expect(container.querySelector('[data-testid="reach-proto-select"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="reach-bypass-acls-toggle"]')).not.toBeNull();

    // 3) Control-Plane Session Check (BGP): hides L4 service presets + concrete knobs, defaults Intent
    fireEvent.click(getByTestId("reach-mode-control_plane_session"));
    expect(getByTestId("reach-mode-hint").textContent ?? "").toContain("TCP/179");
    expect(container.querySelector('[data-testid="reach-preset-https"]')).toBeNull();
    expect(container.querySelector('[data-testid="reach-bgp-context-badge"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="reach-ipv6-pmtud-toggle"]')).toBeNull();
    expect(container.querySelector('[data-testid="reach-packet-size-input"]')).toBeNull();
    expect((getByTestId("reach-intent-select") as HTMLSelectElement).value).toBe(
      "session_must_establish",
    );

    // 4) Failure / What-If Diff: highlights Simulate Down and labels staged snapshot input
    fireEvent.click(getByTestId("reach-mode-what_if"));
    expect(getByTestId("reach-mode-hint").textContent ?? "").toContain("staged snapshot");
    expect(getByTestId("reach-simulate-down-picker").getAttribute("data-highlighted")).toBe("true");
    const stageInput = getByTestId("reach-stage-id-input") as HTMLInputElement;
    expect(stageInput.getAttribute("title")).toContain("Leave blank to diff");
    expect(container.textContent ?? "").toContain("Compare Against Staged Snapshot (optional)");
  });

  it("uses structured Proto select, conditional Dst/Src Ports with validation, and conditional TCP Flags multi-select", () => {
    const { container, getByTestId } = render(
      <ReachabilityStudio
        snapshotId="snap-headers"
        lens="l3_routing"
        devices={["pe-west-01", "pe-east-02"]}
        initialSrc="pe-west-01"
      />,
    );

    fireEvent.click(getByTestId("reach-toggle-custom-headers"));

    const protoSelect = getByTestId("reach-proto-select") as HTMLSelectElement;
    const protoValues = Array.from(protoSelect.options).map((o) => o.value);
    expect(protoValues).toEqual(["any", "tcp", "udp", "icmp", "icmpv6", "gre", "esp", "ospf"]);

    // Default tcp: ports and TCP flags multi-select are visible
    expect(container.querySelector('[data-testid="reach-dst-port-input"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="reach-src-port-input"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="reach-tcp-flags-group"]')).not.toBeNull();

    // Toggle SYN and ACK pills
    const synBtn = getByTestId("reach-tcp-flag-SYN");
    const ackBtn = getByTestId("reach-tcp-flag-ACK");
    expect(synBtn.getAttribute("aria-pressed")).toBe("false");
    fireEvent.click(synBtn);
    fireEvent.click(ackBtn);
    expect(synBtn.getAttribute("aria-pressed")).toBe("true");
    expect(ackBtn.getAttribute("aria-pressed")).toBe("true");

    // Out-of-range port shows inline validation error in concrete mode
    const dstPortInput = getByTestId("reach-dst-port-input") as HTMLInputElement;
    fireEvent.input(dstPortInput, { target: { value: "70000" } });
    expect(container.querySelector('[data-testid="reach-dst-port-error"]')).not.toBeNull();

    // Port range invalid in concrete mode, valid in symbolic mode
    fireEvent.input(dstPortInput, { target: { value: "8000-8080" } });
    expect(container.querySelector('[data-testid="reach-dst-port-error"]')).not.toBeNull();
    fireEvent.click(getByTestId("reach-mode-symbolic"));
    expect(container.querySelector('[data-testid="reach-dst-port-error"]')).toBeNull();

    // Switch proto to udp: ports stay visible, TCP flags hidden
    fireEvent.change(protoSelect, { target: { value: "udp" } });
    expect(container.querySelector('[data-testid="reach-dst-port-input"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="reach-tcp-flags-group"]')).toBeNull();

    // Switch proto to icmp: both ports and TCP flags are hidden
    fireEvent.change(protoSelect, { target: { value: "icmp" } });
    expect(container.querySelector('[data-testid="reach-dst-port-input"]')).toBeNull();
    expect(container.querySelector('[data-testid="reach-src-port-input"]')).toBeNull();
    expect(container.querySelector('[data-testid="reach-tcp-flags-group"]')).toBeNull();
  });

  it("deselects active Service preset and displays Custom indicator when any custom header is modified", () => {
    const { container, getByTestId } = render(
      <ReachabilityStudio
        snapshotId="snap-presets"
        lens="l3_routing"
        devices={["pe-west-01", "pe-east-02"]}
        initialSrc="pe-west-01"
      />,
    );

    const httpsPreset = getByTestId("reach-preset-https");
    expect(httpsPreset.className).toContain("active-preset");
    expect(container.querySelector('[data-testid="reach-custom-preset-badge"]')).toBeNull();

    fireEvent.click(getByTestId("reach-toggle-custom-headers"));

    // Modify Dst Port -> deselects HTTPS preset & shows Custom badge
    fireEvent.input(getByTestId("reach-dst-port-input"), { target: { value: "8443" } });
    expect(httpsPreset.className).not.toContain("active-preset");
    expect(container.querySelector('[data-testid="reach-custom-preset-badge"]')).not.toBeNull();

    // Re-clicking SSH preset re-highlights preset & clears Custom badge
    const sshPreset = getByTestId("reach-preset-ssh");
    fireEvent.click(sshPreset);
    expect(sshPreset.className).toContain("active-preset");
    expect(container.querySelector('[data-testid="reach-custom-preset-badge"]')).toBeNull();

    // Modifying DF=1 checkbox also deselects preset & shows Custom badge
    fireEvent.click(getByTestId("reach-df-bit-toggle"));
    expect(sshPreset.className).not.toContain("active-preset");
    expect(container.querySelector('[data-testid="reach-custom-preset-badge"]')).not.toBeNull();
  });

  it("provides scale-safe typeahead pickers capping rendered suggestions at 25 for 1,200 devices and managing chips", () => {
    const manyDevices = Array.from(
      { length: 1200 },
      (_, idx) => `leaf-dc1-${String(idx + 1).padStart(4, "0")}`,
    );

    const { container, getByTestId } = render(
      <ReachabilityStudio
        snapshotId="snap-scale"
        lens="l3_routing"
        devices={manyDevices}
        initialSrc="leaf-dc1-0001"
      />,
    );

    const traverseInput = getByTestId("reach-must-traverse-input") as HTMLInputElement;
    fireEvent.focus(traverseInput);
    fireEvent.input(traverseInput, { target: { value: "leaf-dc1" } });

    const options = container.querySelectorAll('[data-testid="reach-must-traverse-option"]');
    expect(options.length).toBe(25);
    expect(getByTestId("reach-must-traverse-truncated").textContent ?? "").toContain(
      "Showing 25 of 1200 matches",
    );

    // Narrow filter and select via keyboard ArrowDown + Enter
    fireEvent.input(traverseInput, { target: { value: "leaf-dc1-0042" } });
    fireEvent.keyDown(traverseInput, { key: "Enter" });
    expect(getByTestId("reach-active-constraint-chips").textContent ?? "").toContain(
      "Must Traverse: leaf-dc1-0042",
    );

    // Add Must Avoid via mouseDown on dropdown option
    const avoidInput = getByTestId("reach-must-avoid-input") as HTMLInputElement;
    fireEvent.focus(avoidInput);
    fireEvent.input(avoidInput, { target: { value: "leaf-dc1-0999" } });
    const avoidOpt = container.querySelector(
      '[data-testid="reach-must-avoid-option"]',
    ) as HTMLElement;
    expect(avoidOpt).not.toBeNull();
    fireEvent.mouseDown(avoidOpt);
    expect(getByTestId("reach-active-constraint-chips").textContent ?? "").toContain(
      "Must Avoid: leaf-dc1-0999",
    );

    // Remove the Must Traverse chip
    const removeButtons = getByTestId("reach-active-constraint-chips").querySelectorAll(
      "button.saved-cohort-del",
    );
    expect(removeButtons.length).toBe(2);
    fireEvent.click(removeButtons[0] as HTMLElement);
    expect(getByTestId("reach-active-constraint-chips").textContent ?? "").not.toContain(
      "leaf-dc1-0042",
    );
  });
});
