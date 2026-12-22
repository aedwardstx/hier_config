# Visualizing Network Topologies from `NeutralConfig`

!!! info "Core Visualization & Interactive Canvas Shipped"
    `crates/hier_config_viz` (`VisualGraph` scene IR, all 6 semantic lenses, symmetry/regex/BGP-ASN/MLAG/L2-domain folding, Mermaid/DOT/SVG exporters) and `crates/hier_config_ui`'s Canvas2D compound force-directed + layered topology explorer (including Reachability Studio forward/return ECMP overlays and click-to-fail simulation) **are now shipped** — see [Service, Studio UI & MCP](../service-ui-and-mcp.md). Remaining roadmap items below are **`.drawio` XML export**, **automated PR/MR blast-radius diff comments**, **SRLG / min-cut overlays**, and the **standalone `wasm32` browser bundle**.

## 1. Motivation: Why `NeutralConfig` Changes Network Visualization

Traditional network diagrams fail for two opposite reasons:

1. **Hand-drawn diagrams (Visio, Lucidchart, Draw.io)** are readable because humans group devices by role, site, VRF, and security boundary—but they drift out of date the moment a change lands.
2. **Auto-generated LLDP/SNMP graphs** stay current—but they dump thousands of flat nodes into an unreadable "hairball" with no awareness of Layer 3 routing domains, VRF isolation, L2 broadcast domain boundaries, stateful firewall zones, NAT translations, or actual forwarding paths.

Because `hier_config` v4 already lowers multi-vendor configurations into a typed, vendor-neutral IR (`NeutralConfig`), synthesizes multi-layer graphs (`Layer1Topology`, `Layer2Topology`, `Layer3Topology`, VXLAN/EVPN, MLAG, IPsec, VRRP/HSRP, and AWS/Azure/GCP `hier_config_cloud` fabrics), and evaluates exact symbolic forwarding (`Dataplane`, `BddArena`, `ReachabilityQuestion`), we can generate **semantic, multi-layer, zoomable, diffable, and verifiable topology views** directly from configuration truth—with zero manual drawing.

---

## 2. Core Architecture: The `VisualGraph` Scene IR

Rather than coupling layout or rendering libraries directly to `NeutralConfig` or `NetworkSnapshot`, visualization should be split into two layers:

```text
NeutralConfig + SynthesizedTopology + Dataplane + FactBundle + UnknownsLedger
                                   |
                                   v
         +---------------------------------------------------+
         |  Semantic Projection & Folding Engine (Rust)      |
         |  - Multi-layer lenses (L1/L2, L3, VRF/EVPN, Sec)  |
         |  - Symmetry folding (collapse identical N-leafs)  |
         |  - Cone-of-Influence (flow / diff subgraph)       |
         +---------------------------------------------------+
                                   |
                                   v
                  VisualGraph Scene IR (JSON / Protobuf)
           (compound containers, typed ports/edges, provenance)
                                   |
          +------------------------+------------------------+
          v                        v                        v
   Static Text / CI         Interactive Browser       Vector / Docs
  (Mermaid, DOT, D2)     (ELK.js + WebGL / WASM)     (SVG, .drawio)
```

### Design Principles

- **Deterministic layout inputs**: every node, compound container, port, and edge is emitted in canonical sorted order so diffs in Git or MR comments remain stable.
- **Provenance on every element**: every visual node and edge carries a structured pointer back to its `NeutralConfig` fields (device, VRF, interface, ACL/zone rule, NAT rule, or cloud resource) and source `HConfig` lineage. Clicking an edge or security boundary can surface the exact neutral model and vendor CLI lines that produced it.
- **Zero impact on `hier_config_core`**: lives in a downstream crate (`hier_config_viz`) or projection module inside `hier_config_questions`, keeping core `pip install hier-config` dependency-free.

---

## 3. Six Semantic Lenses Derived from `NeutralConfig`

A single physical topology cannot show L1 cabling, L2 VLANs, BGP peering, EVPN VRFs, and firewall zones simultaneously without visual clutter. Instead, `VisualGraph` projects the same `NetworkSnapshot` through composable **lenses**:

| Lens | `NeutralConfig` / `Dataplane` Sources | What It Renders |
| :--- | :--- | :--- |
| **1. L1 Physical & L2 Broadcast Domains** | `Layer1Topology` (LLDP facts), `Layer2Topology`, LAG/MLAG, STP, SVIs | Physical links, port-channels, MLAG peer-links, STP root/blocked ports, and **nested L2 broadcast domain containers** clipped cleanly at L3 routed/SVI boundaries. |
| **2. L3 Underlay & Routing Protocols** | `Layer3Topology`, `OspfProcess`, `IsisProcess`, `BgpProcess`, `EigrpProcess`, `VrrpGroup`/`HsrpGroup` | L3 P2P/subnet edges colored and badged by active routing protocol (`OSPF Area 0/NSSA`, `IS-IS L1/L2`, `eBGP/iBGP`, `Static`), active/standby FHRP VIPs, ECMP bundle weights, and BGP Route-Reflector hierarchies. |
| **3. VRF, MPLS/VPN & EVPN/VXLAN Overlays** | `VrfConfig`, `EvpnConfig`, `VxlanVni`, `PackedVpnTable` (`RD`/`RT`), `vrf_leak` | Splits multi-tenant devices into per-VRF logical planes, renders VXLAN VTEP tunnels and L2/L3 VNIs, and visualizes inter-VRF Route-Target leaking (`import_rt` ↔ `export_rt`) without tangling underlay and overlay edges. |
| **4. Security Zones, ACLs & NAT Boundaries** | `ZonePolicy`, `IpAccessList`, `NatRule`, `VirtualServer`, `FilterLineReachabilityQuestion` | Stateful firewall zone-to-zone matrices (`Trust → DMZ → Untrust`), ingress/egress ACL choke points badged with shadowed-line counts, and explicit DNAT/SNAT/VIP translation boundaries. |
| **5. Hybrid Cloud + On-Prem Fabric** | `hier_config_cloud` (AWS VPC/TGW/SG/NACL, Azure VNet/NSG/UDR, GCP VPC/Router/FW) + IPsec/WAN edges | Unified diagrams spanning on-prem WAN edges, IPsec/DirectConnect/ExpressRoute/Interconnect links, and cloud VPC/VNet/Transit fabrics in one consistent visual grammar. |
| **6. Epistemic Trust & Operational Drift** | `UnknownsLedger`, `FactBundle` (LLDP/ARP/MAC/BMP), `BmpOracleDiff` | Colors nodes/edges by epistemic verdict (**Proven** = green, **Conditional** = amber, **Unverifiable** = red due to unmodeled forwarding residual) and overlays live operational drift (e.g., dashed red edge where config expects an adjacency that LLDP/BMP reports down). |
| **7. Compliance, `PCI CDE` & Purdue (`L0–L5`) Conduits** *(Wave 2)* | `ZoneAndConduitPolicy`, `PciScopeGraphQuestion`, `PurdueConduitAuditQuestion` | Renders deterministic horizontal Purdue swimlanes (`L5` → `L4` → `L3.5 IDMZ` → `L3` → `L2/L1/L0` per-`cell_id` micro-zones + `SIS` & `PCI CDE` vaults), highlighting verified stateful conduits vs. scope-contagion / level-skipping bypasses ([spec](../verification/pci-and-purdue-segmentation.md)). |

---

## 4. Solving Fleet Scale (`5,000+` Devices): Semantic Zoom & Symmetry Folding

Drawing 5,000 individual nodes on a single canvas is useless to an engineer. `hier_config` already has the semantic primitives needed to compress large topologies into human-readable hierarchies:

### Four-Level Semantic Zoom

1. **Level 0 — Fleet / Region Macro View:**
   - Groups devices by site, region, DC, or cloud account into collapsed compound super-nodes.
   - Inter-site WAN, MPLS, SD-WAN, and Transit Gateway links are aggregated into weighted bundles showing protocol domains and redundancy counts.
2. **Level 1 — Role & Symmetry-Folded Fabric View:**
   - Uses `hier_config`'s **Fleet Symmetry / FIB Equivalence Classes** (`SharedRibCache` / `SharedFibCache` / `FleetPolicyStore` structural hashes) to collapse structurally identical peers into a single stacked card—e.g., **`NX-OS DC Leaves (×120)`** or **`IOS-XE Branches (×240)`**.
   - **Snowflake highlighting**: if 119 leaves share the exact same policy and routing structure while `dc-leaf-0042` has an extra static route or ACL rule, the renderer folds the 119 identical leaves into one card and pops `dc-leaf-0042` out beside it with a visual "deviation" badge.
3. **Level 2 — Site / Device / VRF Detail View:**
   - Expanding a site or stacked card reveals individual devices, L2 broadcast domain boxes, per-VRF routing slices, interface ports, ACL/zone bindings, and NAT rules.
4. **Level 3 — Cone-of-Influence (Query Subgraph View):**
   - Given a `traceroute`, `bidirectionalTraceroute`, `reachability`, or `differentialReachability` query, extracts **only the minimal transit subgraph** (typically 5–30 nodes) touched by that flow or header space.
   - Annotates forward vs. return paths, ECMP splits, NAT IP/port rewrites, stateful firewall session creation, and the exact interface/ACL line responsible for a `DeniedIn`/`DeniedOut`/`NoRoute` disposition.

---

## 5. High-Value Workflows Powered by Topology Visualization

### 5.1 Pull-Request Blast-Radius Diagrams (`snap.fork()`)

*(Tracked alongside editable `.drawio` export as **Wave 3 (`3.4D`)** in the [Master Prioritized Backlog](prioritized-master-backlog.md).)*

When a CI pipeline evaluates a proposed change on an ephemeral `snap.fork()`, `hier_config` can emit a compact **Visual Diff Diagram** (Mermaid or SVG) directly into the GitLab MR / GitHub PR comment:

- **Changed nodes** highlighted in blue with a summary badge (`+2 ACL lines`, `-1 BGP peer`).
- **Newly permitted flows** (`differentialReachability` `Denied → Accepted`) rendered as solid green arrows.
- **Broken / newly blocked flows** (`Accepted → Denied/NoRoute`) rendered as bold red arrows terminating at the exact blocking hop.
- Automatic symmetry folding + Cone-of-Influence pruning ensures the MR diagram stays under ~25 nodes even for a 5,000-device fleet.

### 5.2 Resilience, Min-Cut & Failure-Simulation Overlays

- Overlay **ARC-style min-cut edges** and **SRLG shared-fate groups** directly onto the L1/L3 graph so single points of failure stand out visually.
- Interactive "click-to-fail" link/device toggles on an ephemeral `snap.fork()` immediately recompute convergence (sub-second via `hier_config`'s CoW fork) and animate rerouted paths and newly exposed asymmetric firewall drops.

### 5.3 Multi-Target Exporters from One IR

| Target | Best For | Key Capabilities |
| :--- | :--- | :--- |
| **Mermaid (`flowchart` / subgraphs)** | MR comments, MkDocs, Runbooks, AI agent chat responses | Zero external dependencies; native GitHub/GitLab/MkDocs rendering; automatic node-cap guard + symmetry folding. |
| **Graphviz DOT / D2** | High-density static architecture docs, automated PDF/SVG pipelines | Clean compound clusters (`cluster_site`, `cluster_vrf`, `cluster_vlan`) and deterministic port-to-port edge routing. |
| **Interactive Web Viewer (`ELK.js` + Canvas/WebGL)** | Live exploration of `500–5,000+` device fleets | Hierarchical orthogonal layout (ELK layered algorithm), lens toggles, click-to-inspect `NeutralConfig` / vendor CLI, live search, and click-to-trace. |
| **In-Browser WASM Mode (`wasm32`)** | Air-gapped / zero-backend single-site inspection | Compiles `hier_config` + `VisualGraph` projection to WebAssembly so engineers can drop config files into a local static HTML page and explore topology + traceroute with zero server setup. |
| **Draw.io (`.drawio` XML) / SVG** | Architecture review boards, compliance evidence packages | Generates editable `.drawio` diagrams pre-populated with exact interface/IP/VRF labels from `NeutralConfig`. |

---

## 6. Phased Implementation Roadmap

| Phase | Status | Scope | Confidence | Effort | Deliverables |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Phase 1 — `VisualGraph` IR & Cone-of-Influence Exporters** | **Shipped** | Core scene graph structs + deterministic **Mermaid**, **Graphviz DOT**, and **SVG** exporters in `crates/hier_config_viz`. | **100%** | Done | Shipped in `crates/hier_config_viz`. |
| **Phase 2 — Multi-Layer Lenses & Symmetry Folding** | **Shipped (Core)** | All 6 semantic lenses + structural symmetry, regex, BGP-ASN, MLAG/vPC, and L2-domain folding (`×N` stacked cards with snowflake pop-out). *(Remaining: `.drawio` XML exporter & SRLG min-cut overlay.)* | **90%** | Small | Core shipped; `.drawio` XML & SRLG overlay tracked in Wave 3 (`3.4A` / `3.4D`). |
| **Phase 3 — Interactive Web / WASM Topology Explorer** | **Web Shipped; `wasm32` Planned** | Interactive Canvas2D (`flatbush` spatial index + DPR cap) compound topology explorer & Reachability Studio path overlay shipped in `hier_config_ui`; standalone zero-server `wasm32` bundle tracked in Wave 5. | **85%** | Medium | Studio Canvas shipped; PR Mermaid/SVG diff bot (`3.4D`) & `wasm32` bundle (`5.1`) remain. |
