# Pure-Rust Service, Interactive Studio UI & MCP

> **Experimental** — Pure-Rust downstream crates (`hier_config_viz`,
> `hier_config_server`, `hier_config_ui`) exposing a single-port Axum server
> with REST / OpenAPI 3.1, SSE, SARIF v2.1.0, zero-Leptos `SafeHtml` SSR +
> strict TypeScript/Preact Studio UI, and layered Model Context Protocol (MCP)
> support.

## Architecture

| Crate | Purpose |
|---|---|
| `crates/hier_config_viz` | Zero-web-dependency `VisualGraph` scene IR, 6 semantic lenses, symmetry folding (`×N` + snowflake pop-out), Cone-of-Influence extraction, and Mermaid/DOT/SVG exporters. |
| `crates/hier_config_server` | Transport-agnostic `ApplicationService`, `SnapshotRegistry` (named `Arc<Network>` snapshots + TTL-evicted ephemeral `StagedNetwork` sessions + `ModelEvent` SSE broadcast), pluggable auth (`none`, `proxy-headers`, `bearer-token`), REST + OpenAPI 3.1 (`/api/v1/openapi.json`), SARIF v2.1.0, and MCP (`/mcp` + `mcp-stdio`). |
| `crates/hier_config_ui` | Zero-Leptos `SafeHtml` SSR Studio UI with embedded strict TypeScript + Preact + `flatbush` Canvas2D assets (`crates/hier_config_ui/web/`), mounted at `/` on the exact same Axum router and auth boundary (`hier-config-ui` binary). |

---

## Quick Start

Launch the unified single-port Studio UI, REST API, and MCP endpoint with both
the `examples/` catalog and the `testdata/scenarios/` JSON scenario catalog
(`native/` and `behavioral/` subdirectories) wired in:

```bash
cargo run --profile dev-release --locked -p hier_config_ui --bin hier-config-ui -- \
  --examples-dir examples \
  --scenarios-dir testdata/scenarios \
  --enable-mcp
```

Use `--profile dev-release` (`lto = false`, `codegen-units = 16`, incremental)
for fast local iteration (~95% release speed without single-threaded LTO link
stalls). `cargo build` and `cargo test` never require `bun` or network access
because prebuilt `crates/hier_config_ui/assets/dist/{studio.js,studio.css}` are
checked into Git and embedded via `include_str!`. To rebuild or verify the
TypeScript workspace locally:

```bash
uv run --no-sync ./scripts/build.py ui-check
```

Then open `http://127.0.0.1:8080/` in your browser:

- `/` — Zero-Leptos `SafeHtml` SSR + Preact/TypeScript Studio UI (Reachability
  Studio, Topology Canvas & What-If Sandbox, 3-Pane Provenance Explorer,
  Schema-Driven Question Workbench, Assertions Tab, Fleet Health Dashboard)
- `/api/v1/openapi.json` — OpenAPI 3.1 specification
- `/api/v1/datasets` — Discoverable `examples/` and JSON scenario catalog
  (including `scenario:behavioral/tri_domain_reference_network`)
- `/mcp` — MCP Streamable HTTP endpoint (opt-in via `--enable-mcp`)

For headless API/MCP deployments without the UI binary:

```bash
cargo run --locked -p hier_config_server --bin hier-config-server -- \
  --examples-dir examples \
  --scenarios-dir testdata/scenarios \
  --enable-mcp
```

For local IDE MCP over `stdio` (zero listening ports):

```bash
cargo run --locked -p hier_config_server --bin hier-config-server -- \
  --examples-dir examples \
  --scenarios-dir testdata/scenarios \
  mcp-stdio
```

---

## Dataset Loaders

`hier_config_server` ships three first-class dataset loaders:

1. **Standard Snapshot Directories (`--snapshot [id=]path`):** Lazily opens
   `<dir>/configs/` (or `<dir>`) plus optional `layer1_topology.json` and
   `facts.json` via `Network::open()`.
2. **Examples Directory Loader (`--examples-dir examples/`):** Automatically
   discovers self-contained example directories under `examples/`, supporting
   mixed vendor CLI files (`*.cfg`, `*.conf`) **and** `NeutralConfig` /
   `DeviceConfig` JSON files (such as `fw1.json`, `lb1.json`, `nfv-ips1.json`,
   `sdwan1.json`) plus `layer1_topology.json` / `topology.json`. Datasets load
   on demand as `example:<dir>` via the UI Dataset Switcher,
   `POST /api/v1/datasets/load`, or the MCP `load_dataset` tool.
3. **Declarative & Behavioral JSON Scenario Loader (`--scenarios-dir testdata/scenarios/`
   and `--scenario <file.json>`):** Recursively discovers `schema_version: 1`
   JSON scenarios across subdirectories (such as `native/` and `behavioral/`),
   supporting both vendor CLI `config` devices and inline structured
   `"platform": "NEUTRAL"` devices (`neutral` JSON hydrated via
   `NeutralConfig::from_json()`), `layer1_edges`, `hosts`, `cloud`
   (AWS/Azure/GCP), `firewall_manager` (Panorama/FortiManager),
   `operational_facts`, embedded `audit_suite` blocks, `"builtin_hygiene_checks"`
   toggles for intentional negative/obstructed enclaves, and named check
   metadata (`id`, `category`, `severity`, `description`). Scenarios load on
   demand as `scenario:<subdir>/<stem>` (for example,
   `scenario:behavioral/tri_domain_reference_network`) and expose their checks
   and assertions directly in the Question Workbench and Assertions Tab.

---

## Reachability Studio UI

The Studio UI includes a full-featured **Reachability Studio** tightly integrated
with the interactive `VisualGraph` canvas:

1. **Smart Intent Bar & Live Endpoint Omnibox:**
   - Four unified analysis modes: **`Concrete Trace`**, **`Symbolic Proof`**,
     **`Failure / What-If`**, and **`BGP Session`**.
   - Live debounced endpoint auto-resolution pills backed by
     `POST /api/v1/snapshots/{id}/reachability/resolve-endpoint`, resolving
     IPv4/IPv6 addresses and CIDRs (via `ip_owners`, connected subnet longest-prefix
     match, and active VRRP/HSRP virtual IPs), hostnames, globs (`dc-leaf-*`),
     `node[iface]`, and `@vrf(...)` into concrete `StartLocation`s and
     `HeaderConstraint`s while surfacing structured VRF ambiguity prompts when
     an RFC 1918 prefix overlaps multiple tenant VRFs.
   - 1-click service presets (`HTTPS`, `SSH`, `DNS`, `BGP`, `OSPF`, `ICMP`,
     `NTP`, `VXLAN`, `IPsec`), bidirectional stateful return toggle,
     `ignore_filters` routing-vs-ACL isolation toggle, mandatory/forbidden
     waypoint chips, packet MTU size input, L7 `http_host` / `tls_sni` /
     `http_url` fields, and click-to-sever L1 link/node failure simulation.
2. **Bidirectional & Transformation Canvas Overlay (`path_viz.ts`):**
   - Renders forward ECMP DAG branches (solid) alongside stateful reverse return
     paths (dashed), highlighting `AsymmetricFirewallDrop` divergence when a
     return flow lands on an unsynchronized firewall or blocked interface.
   - Displays inline NAT44/NAT66/NAT64 rewrite pills, MPLS label-stack / SRv6
     `uSID` / VXLAN VNI / IPsec encapsulation badges, `MplsBypassedL3Acl`
     transit P-router annotations, and ACL/MTU drop pins, automatically
     unfolding the relevant transit cone on folded fleet graphs.
3. **Hop-by-Hop Packet Diff Ledger, Symbolic Header-Cube Matrix & Save-as-Assertion:**
   - Upgraded `HopDecisionCard` displaying a 6-field `PacketDiff` (`src_ip`,
     `dst_ip`, `src_port`, `dst_port`, `dscp`, `encap`) per hop with clickable
     ACL, PBR, and security-zone rule provenance links into the Config Explorer.
   - **Symbolic Cohort Matrix & 336-bit Header-Cube Explorer** rendering compact
     disjoint human-readable header cubes (`summarize_header_space`) alongside
     concrete witness replay and **1-click "Save as Assertion"** export to
     `NetworkAssertion` JSON (`network_can_reach` / `network_cannot_reach`).

---

## Uncapped Fleet Scale, Unified Reachability REST API & Root-Cause Assertions

### Uncapped Demand-Driven Execution (No 60-Device Ceiling)

`hier_config_server` imposes **zero artificial device-count caps** on topology
queries, reachability analysis, relationship discovery, or fleet assertions:

- **Eager & Scenario Snapshots:** Execute directly across the full snapshot
  (100, 250, 500+ devices) with zero truncation or refusal errors.
- **Multi-Thousand-Device Lazy Repositories:** `FleetRoutingSkeleton` indexes
  per-device interface subnets, VRF RTs, BGP peer IPs, and tunnel endpoints so
  scoped reachability and session queries hydrate only the exact multi-hop
  L2/L3/BGP/VXLAN/tunnel **Transit Cone**, while broad fleet-wide hygiene and
  audit assertions stream in bounded **128-device site-cohort batches**.

### Unified Reachability REST Endpoints

| Endpoint | Purpose |
|---|---|
| `POST /api/v1/snapshots/{id}/reachability/resolve-endpoint` | Resolves free-text IP/CIDR, hostname, glob, `node[iface]`, and `@vrf(...)` specs into concrete `(node, vrf, iface)` candidates, VRRP/HSRP VIP owners, or VRF ambiguity choices. |
| `POST /api/v1/snapshots/{id}/reachability/analyze` | Unified entrypoint for `trace` (forward + stateful return ECMP DAGs + per-hop packet diffs + dual-stack `v4`/`v6` drift), `symbolic` (336-bit BDD equivalence classes + disjoint header cubes), `what_if` (ephemeral `fail_nodes` / `fail_edges` + `StagedNetwork` differential matrix), and `bgp_session` (bidirectional `TCP/179` initiator/responder reachability, TTL/GTSM budget, zero-NAT check, and `AdjacencyObstructionReport` diagnostics). |

### Root-Cause Assertion Cards & Canvas Witness Replay

Every failing `AssertionItem` and `AuditFinding` carries a structured
`AssertionFailureDiagnosis` (`failure_kind`, blamed `device` / `interface` /
`vrf` / `rule_name` / `rule_seq`, concrete witness 5-tuple + hop summary, and
`AdjacencyObstructionReport` zero-row stage disambiguation distinguishing
missing config vs. blocked control-plane packets vs. route-policy rejection).
In the Studio UI **Assertions Tab**, scenario checks and `audit_suite` items
display domain category pills, blame badges, and a 1-click **"Trace on Canvas"**
action that replays the witness packet directly on the topology graph.

---

## Model Context Protocol (MCP) Tools

When launched with `--enable-mcp` (Streamable HTTP at `POST /mcp`) or
`mcp-stdio`, `hier_config_server` exposes structured verification tools for AI
assistants and IDE agents:

- `load_dataset` — Discover and load `example:<dir>` or `scenario:<subdir>/<stem>` snapshots on demand.
- `resolve_network_endpoint` — Resolve an IP, CIDR, hostname, VIP, or `node[iface]` into canonical `(node, vrf, interface)` endpoints and detect VRF overlap ambiguities.
- `trace_packet_bidirectional` — Run concrete forward + stateful reverse ECMP packet traces with optional `ignore_filters`, L7 context, waypoints, and ephemeral `fail_nodes` / `fail_edges`.
- `verify_bgp_session_reachability` — Diagnose single-hop, multi-hop, or inside-tunnel BGP sessions (`TCP/179` SYN + SYN-ACK, `ebgp-multihop` / GTSM TTL, transit NAT corruption, CoPP/`lo0` filters, and parent tunnel state).
- `verify_reachability_symbolic` — Prove all-packets reachability or isolation symbolically over the 336-bit IPv4/IPv6 header space, returning disjoint header cubes and concrete witness packets.
- `diff_reachability_whatif` — Quantify differential flow changes (`NewlyPermitted`, `NewlyDropped`, `DispositionChanged`) across staged config edits or simulated link/node failures.
- `query_topology_and_ribs` — Execute any parameterized topology, RIB, MPLS/SRv6, EVPN, multicast, security, or hygiene question (`question` + `params` JSON object).
- `run_assertions` — Evaluate embedded scenario checks and `NetworkAuditSuite` assertions with structured `AssertionFailureDiagnosis` root-cause attribution.

---

## Semantic Visualization Lenses (`hier_config_viz`)

`GET /api/v1/snapshots/{id}/graph?lens=<lens>&fold=true&format=json|mermaid|dot|svg`
supports seven semantic lenses:

- `l1_interfaces` — Physical L1 wiring and interface inventory
- `l2_stp` — L2 switching, MLAG peer-links, and per-VLAN STP root/blocked ports
- `l3_routing` — L3 adjacencies plus BGP, OSPF, and IS-IS session compatibility
- `vrf_evpn_multicast` — VRF overlays, VXLAN, GRE/IPsec tunnels, and SD-WAN
- `security_nat` — Security zones, ACL/NAT counts, and load-balancer VIPs
- `epistemic_trust` — Unknowns Ledger `Proven` / `Conditional` / `Unverifiable` heatmap
- `compliance` — Policy-enforcement points vs transit devices. Overlay PCI scope tiers, Purdue levels, and segmentation leak paths with `POST /api/v1/snapshots/{id}/segmentation` (`views: ["viz"]`) and `hier_config_viz::apply_compliance_overlay`

---

## Security & Reverse-Proxy Deployment

See `SECURITY.md` in the repository root for loopback bind guards, `SecretValue`
redaction, path sandboxing, `--read-only` enforcement, and `oauth2-proxy`,
Caddy, and Nginx deployment snippets.
