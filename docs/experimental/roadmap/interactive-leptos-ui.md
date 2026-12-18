# Interactive Network Studio UI (Rust + Leptos)

## 1. Vision & Motivation

`hier_config` v4 already parses multi-vendor configurations into a typed vendor-neutral IR (`NeutralConfig`), synthesizes multi-layer topologies (`Layer1Topology`, `Layer2Topology`, STP, `Layer3Topology`, BGP/OSPF/IS-IS/EIGRP, VXLAN/EVPN, MLAG, VRRP/HSRP, IPsec, and cloud fabrics), evaluates exact symbolic BDD reachability, and supports demand-driven lazy loading (`LazySnapshot` / `Network`) with Copy-on-Write candidate staging (`StagedNetwork`).

Today, those capabilities are accessed programmatically through Rust and Python APIs. While code-first workflows excel in CI/CD and automation, **network engineers troubleshooting an outage, reviewing a firewall change, or onboarding onto a complex fabric need an interactive visual studio** where they can:

1. **Inspect the live data model (`NeutralConfig` + `ResidualConfig`)** alongside original vendor CLI with bidirectional provenance highlighting.
2. **Explore multi-layer topology relationships interactively**—switching seamlessly between physical cabling, interfaces, Spanning Tree (root/designated/blocked ports per VLAN), L3 subnets, BGP peering sessions, VRF/EVPN overlays, and security zones.
3. **Ask verification questions without memorizing syntax**—running traceroute, policy-path, shadowed-ACL, route-table, and symbolic reachability queries directly against the model and seeing answers highlighted on the graph.
4. **Test "what-if" changes and link failures live** using `StagedNetwork` Copy-on-Write overlays and immediately preview both the semantic blast radius and the generated `WorkflowRemediation` CLI + rollback.

---

## 2. Why Rust + Leptos

Building the UI in **Leptos** (a fine-grained reactive Rust web framework) provides structural advantages over a separate TypeScript/React frontend:

- **Single source of truth for types (zero schema drift):** `NeutralConfig`, `AnswerTable`, `TraceReport`, `PolicyPathReport`, `ReachabilityDiff`, `EpistemicVerdict`, `SiteSymmetryReport`, `ResiliencyIssue`, and `VisualGraph` (see [Topology Visualization](topology-visualization.md)) compile directly into the UI crate. Adding a field to the IR or a new question immediately surfaces in the UI compiler.
- **Dual deployment modes from one codebase:**
  - **Local / Enterprise Studio (`Leptos SSR + Axum`):** A single binary (`hier-config ui ./snapshots/dc1`) embeds an Axum server backed directly by `Arc<Network>` (`LazySnapshot`). Opening a 5,000-device directory starts in milliseconds with zero upfront parsing, hydrating devices on demand as the engineer clicks, filters, or traces.
  - **Air-Gapped Browser Sandbox (`Leptos CSR` + `wasm32-unknown-unknown`):** Compiles the core verification crates and Leptos UI into a static WebAssembly bundle so engineers can drag-and-drop 1–50 configs into a local browser tab with zero backend server and zero data leaving their laptop.
- **Fine-grained signal reactivity at fleet scale:** Leptos updates only the specific DOM nodes or canvas layers bound to a changed signal (no virtual-DOM diffing across 50,000 RIB rows or 1,000 SVG/Canvas elements), keeping lens toggles, table filtering, and click-to-fail simulations responsive.
- **Zero impact on `hier_config_core` or Python wheels:** Lives in an isolated downstream workspace crate (`crates/hier_config_ui`, optional `hier-config-ui` binary), keeping `pip install hier-config` minimal and untouched.

```text
+-----------------------------------------------------------------------------------+
|                        Leptos Reactive UI (crates/hier_config_ui)                 |
|  +------------------+  +------------------+  +----------------+  +-------------+  |
|  | Topology Canvas  |  | Data Model & CLI |  | Question &     |  | What-If &   |  |
|  | (VisualGraph +   |  | Provenance Tree  |  | Visual Trace   |  | Blast-Radius|  |
|  |  WebGL/Canvas)   |  | (Neutral+HConfig)|  | Workbench      |  | Sandbox     |  |
|  +------------------+  +------------------+  +----------------+  +-------------+  |
+-----------------------------------------+-----------------------------------------+
                                          |
                 +------------------------+------------------------+
                 v                                                 v
     Local / Enterprise Mode                              Air-Gapped WASM Mode
   Leptos Server Functions (Axum)                         In-Browser wasm32 Engine
   -> Arc<Network> (LazySnapshot)                         -> In-Memory Network
   -> Optional Remote hier_config_server                  -> Drag-and-Drop Configs
```

---

## 3. Core Studio Workspaces

### 3.1 Interactive Multi-Layer Topology Explorer

Built directly on top of the `VisualGraph` scene IR and 6 semantic lenses defined in [Topology Visualization](topology-visualization.md), rendered via a hybrid **Canvas/WebGL graph viewport** (using hierarchical ELK/layered layout for crisp Clos/campus/WAN readability) paired with reactive Leptos inspector panels:

- **Composable Relationship Lenses:** Toggle and layer distinct relationship graphs without creating a hairball:
  - **L1 & Interfaces:** Physical links, LAG/port-channel bundles, MLAG/vPC peer-links, speed/MTU mismatches, and live `FactBundle` operational state (`up`/`down`/optics warnings).
  - **L2 & Spanning Tree (STP/RSTP/MSTP):** Per-VLAN selector highlighting the elected **root bridge**, **root ports**, **designated ports**, and **blocked/alternate ports** (dashed amber edges), plus L2 broadcast-domain containers clipped at L3 SVI/routed boundaries.
  - **L3 & Routing Protocols (BGP / OSPF / IS-IS / EIGRP):**
    - **BGP View:** Groups nodes by Autonomous System (`ASN`), distinguishes `eBGP` vs. `iBGP` and Route-Reflector client hierarchies, and color-codes every session by `BgpSessionCompatibility` (`UNIQUE_MATCH` = green, AS/auth/VRF/local-IP mismatch = red with hover diagnosis).
    - **IGP View:** Colors OSPF areas (Area 0, stub, NSSA, virtual links) and IS-IS L1/L2 domains, badging link costs and passive/mismatched-timer interfaces.
  - **VRF, MPLS & EVPN/VXLAN Overlays:** Per-VRF plane filter showing VTEP tunnels, L2/L3 VNIs, and inter-VRF Route-Target leaking (`import_rt` ↔ `export_rt`).
  - **Security Zones, ACLs & NAT:** Zone-to-zone policy matrices, ACL attachment choke points badged with shadowed-rule counts, and DNAT/SNAT/VIP translation boundaries.
  - **Epistemic Trust & Operational Drift:** Colors nodes by `EpistemicVerdict` (**Proven** = green, **Conditional** = amber, **Unverifiable** = red) and overlays live LLDP/BMP drift.
- **Click-to-Explore Relationship Drawer:** Clicking any node or edge opens a contextual relationship inspector:
  - *Click a BGP edge* → side-by-side local/remote peer parameters, VRF, timers, auth/max-prefix posture, applied import/export route-maps, and the exact vendor CLI stanzas on both devices.
  - *Click an interface/link* → peer interface, VLAN trunking/native VLAN, STP role per VLAN, IPv4/IPv6 addressing, VRF, bound ACLs/zones, and NAT rules.
  - *Click a folded symmetry card* (e.g., `DC Leaves (×120)`) → expands member list and highlights any drifted **snowflake** devices with structural feature diffs.
- **Live Lazy-Hydration Telemetry Pill:** Displays real-time `LazySnapshotStats` (`Hydrated: 12 / 5,000 devices • Tier 1 • 9 ms`) so engineers see demand-driven loading in action.

### 3.2 Interactive `NeutralConfig` Data Model & Provenance Explorer

A dedicated device and fleet data-model browser that makes `hier_config`'s vendor-neutral IR transparent and inspectable:

- **Linked 3-Pane View:**
  1. **Structured IR Navigator:** Collapsible tree and typed tables for `NeutralConfig` sections—Interfaces, VRFs, Routing Protocols (BGP/OSPF/IS-IS/Static), Route Policies/Prefix Lists, ACLs/Object Groups, Zone Policies, NAT, VLANs/STP, EVPN/VXLAN, FHRP, and Cloud resources.
  2. **Original Vendor CLI (`HConfig`) Pane:** Syntax-highlighted source configuration.
  3. **`ResidualConfig` & Unknowns Pane:** Unmodeled vendor commands grouped by `ResidualCategory` and `ResidualImpact` (`Critical`, `Warning`, `Benign`), explaining exactly *why* a device's `EpistemicVerdict` is `Proven`, `Conditional`, or `Unverifiable`.
- **Bidirectional Cross-Highlighting:** Clicking a `NeutralInterface` or `BgpPeer` highlights the exact vendor CLI lines that produced it; clicking a line in the vendor config jumps directly to the corresponding IR node (or its `ResidualConfig` entry).
- **Live Cross-Vendor Codec Preview:** Optional side-by-side tab calling `NeutralConfig::to_hconfig(target_platform)` to preview how a device's neutral model renders to another vendor (e.g., Cisco IOS → Arista EOS or Juniper Junos) with strict residual-audit callouts.

### 3.3 Interactive Question Workbench & Visual Traceroute

Turns `Network`'s four namespaces (`routing`, `security`, `topology`, `hygiene`) into an approachable, zero-memorization query IDE:

- **Schema-Driven Question Builder:**
  - Autocompleting inputs for glob node selectors (`fw-*`, `spine-*`), VRFs, interfaces, filter names, `Packet` builders (`TCP`/`UDP`/`ICMP` + flags), and symbolic `Traffic` flow-space constraints.
  - **"Copy as Code" Exporter:** Every interactive query includes a one-click button that emits the exact equivalent **Python (`Network`)**, **Rust (`Network`)**, or **CLI** snippet so ad-hoc exploration converts directly into permanent CI tests.
- **Visual Traceroute & Policy-Path Playback:**
  - Click *Origin Node* → enter *Destination IP / Port* (or click two nodes on the topology canvas) to run `net.trace()` and `net.policy_path()`.
  - Isolates the **Cone-of-Influence subgraph**, animates forward and stateful reverse ECMP branches, displays per-hop VRF lookups, NAT 5-tuple rewrites, matched ACL/zone-policy rule indices, asymmetric stateful return-path warnings, minimal enforcement cut-sets, and the path-scoped `EpistemicVerdict`.
- **High-Performance Virtualized `AnswerTable` Grid:**
  - Supports 100,000+ RIB/route rows via virtualized scrolling, instant multi-column sorting/filtering, row-to-graph hover highlighting (hovering a shadowed ACL rule or broken BGP session highlights that node/edge on the canvas), and one-click JSON/CSV/Parquet export.

### 3.4 "What-If" Change Sandbox & Blast-Radius Studio

Powered directly by `Network::stage()`, `Network::stage_cli()`, and scoped Copy-on-Write `StagedNetwork::diff_reachability()`:

- **Click-to-Fail Chaos Toggles:** Right-click any link or device on the canvas → **"Simulate Link/Node Down"**. Stages `shutdown` via `stage_cli` in milliseconds, recomputes control-plane convergence and STP/FHRP failover, and visually highlights rerouted flows, newly exposed SPOFs, or asymmetric stateful firewall drops.
- **Inline Config / CLI Patch Staging:** Edit a device's configuration or enter an incremental CLI patch (`ip access-list extended EDGE_IN` / `no ...`), click **"Verify Blast Radius"**, and inspect:
  - **Visual Reachability Diff:** Newly permitted flows rendered in green, regressed/dropped flows rendered in red terminating at the exact blocking hop/ACL rule.
  - **Live Audit Gate:** Re-runs `NetworkAuditSuite` differentially (`staged.audit(suite)`) with instant pass/fail badges.
  - **Closed-Loop `WorkflowRemediation` Drawer:** Displays the minimal, vendor-accurate remediation CLI and automatic rollback CLI side-by-side, ready for export or PR attachment.

### 3.5 Fleet Health, Symmetry & Compliance Dashboard

A landing overview for large snapshots (`100–5,000+` devices):

- **Site Symmetry & Snowflakes (`SiteSymmetryReport`):** Visual cohort cards (`Branch Template A × 84`, `DC Spine × 16`) with one-click drill-down into structural snowflakes and their exact missing/extra features.
- **Zero-Config Resiliency & Control-Plane Security:** Ranked findings from `ResiliencyScannerQuestion` (SPOFs, MLAG orphans, untracked statics, timer SLO violations) and `ControlPlaneSecurityQuestion` (missing BGP `maximum-prefix`, MD5/TCP-AO mismatches, CoPP gaps), each linked directly to the topology canvas and source CLI.
- **Unknowns Coverage Heatmap:** Fleet-wide breakdown of `Proven` vs. `Conditional` vs. `Unverifiable` devices and top unmodeled residual patterns ranked by device count.

---

## 4. Architecture & Crate Boundaries

| Crate / Component | Role | Key Dependencies |
|---|---|---|
| `crates/hier_config_viz` *(planned)* | Pure-Rust `VisualGraph` scene IR, 6 semantic lenses, symmetry folding, Cone-of-Influence subgraph extraction, Mermaid/DOT/SVG exporters. | `hier_config_ir`, `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions` |
| `crates/hier_config_ui` *(planned)* | Leptos reactive frontend + Axum server functions (`ssr` feature) and standalone browser bundle (`csr` / `wasm32` feature). | `leptos`, `axum` (SSR), `hier_config_questions`, `hier_config_viz` |
| `hier_config_core` *(untouched)* | Remains an immutable, zero-dependency syntax/remediation foundation. | None |

### Handling Large Graphs Smoothly in the Browser

- **Server-side projection & folding:** For fleets > ~200 nodes, the Axum/Rust backend computes `VisualGraph` symmetry folding and Cone-of-Influence pruning *before* sending graph payloads to the browser, keeping the active viewport under ~50–300 visible elements at any zoom level.
- **Progressive lazy hydration:** Clicking an unhydrated site or device triggers a targeted Tier 0/1/2 server function call against `Arc<Network>`, returning only the delta (`NeutralConfig` + immediate neighborhood) rather than materializing the entire fleet.
- **URL-addressable state:** Every lens selection, zoom target, question query, and trace flow serializes into the URL query string so engineers can paste a deep link into a Slack incident channel or GitLab MR comment.

---

## 5. Phased Implementation Plan

| Phase | Scope | Confidence | Effort | Key Deliverables |
|---|---|---|---|---|
| **Phase 1 — Local Studio Shell, Data Model Explorer & Question Workbench** | Single-binary `hier-config ui <dir>` (Leptos SSR + Axum over `Arc<Network>`). Device list, `NeutralConfig` ↔ `HConfig` ↔ `ResidualConfig` linked inspector, schema-driven Question Workbench with virtualized `AnswerTable`, "Copy as Python/Rust", and live `LazySnapshotStats`. | **90%** | **M (2–3 weeks)** | `crates/hier_config_ui` scaffold, SSR/Axum server functions, Data Model Explorer, Question Workbench, virtualized table grid. |
| **Phase 2 — Interactive Multi-Layer Topology Canvas** | Integrate `VisualGraph` (`hier_config_viz`) with Canvas/WebGL viewport and ELK/layered layout. Composable lenses (L1/Interfaces, L2/STP per-VLAN, L3/BGP/OSPF/IS-IS, VRF/EVPN, Security/NAT, Epistemic Trust), click-to-inspect relationship drawers, symmetry folding, and visual `trace()` / `policy_path()` playback. | **85%** | **L (3–5 weeks)** | Interactive topology canvas, relationship inspector drawers, BGP/STP/Interface lenses, visual traceroute & policy-path overlay. |
| **Phase 3 — Interactive What-If Sandbox & Fleet Health Dashboard** | CoW `StagedNetwork` integration: click-to-fail link/device toggles, inline config/CLI patch editor, visual `diff_reachability()` blast-radius overlay, live `WorkflowRemediation` + rollback viewer, and Fleet Health dashboard (Site Symmetry, Resiliency, Control-Plane Security, Unknowns heatmap). | **85%** | **M–L (3–4 weeks)** | Interactive what-if sandbox, click-to-fail chaos toggles, visual diff overlay, remediation preview, fleet dashboard. |
| **Phase 4 — Air-Gapped WASM Bundle & Remote Multi-Branch Mode** | Compile `hier_config_ui` with `csr` + `wasm32` for zero-server drag-and-drop browser use, and add an optional remote client adapter connecting the Leptos UI to `hier_config_server` ([Programmatic Service Exposure](service-exposure.md)) for multi-branch `(branch, commit)` GitOps exploration. | **80%** | **M (2–3 weeks)** | Standalone static WASM build, remote `hier_config_server` adapter, branch/PR comparison switcher. |
