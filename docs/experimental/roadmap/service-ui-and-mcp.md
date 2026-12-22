# Unified API, Interactive Studio UI & MCP Roadmap

!!! info "Phases 1–3 Core Shipped — Architecture Updated to Zero-Leptos `SafeHtml` + Preact/TypeScript"
    `crates/hier_config_viz`, `crates/hier_config_server`, and `crates/hier_config_ui` (including single-port REST / OpenAPI 3.1, SSE, SARIF v2.1.0, Reachability Studio UI, 6-lens Canvas2D topology explorer, uncapped `FleetRoutingSkeleton` transit-cone hydration, root-cause `AssertionFailureDiagnosis`, and `/mcp` + `mcp-stdio` tools) **are now shipped** — see the live user guide at **[Service, Studio UI & MCP](../service-ui-and-mcp.md)**.

    During implementation, full-stack `leptos` / `leptos_axum` SSR was deliberately replaced with **zero-Leptos `SafeHtml` SSR + strict TypeScript/Preact + `flatbush` Canvas2D** (`crates/hier_config_ui/web/`), cutting Rust proc-macro/crate bloat and capping browser heap/canvas memory on 4,600+ device fleets. Sections below preserve the multi-surface design reference while highlighting **remaining Phase 4+ deliverables** (`gRPC + Apache Arrow Flight`, `Dual-Mode Python RemoteSnapshot`, standalone `wasm32` bundle, and `ArtifactBundleRef` / `CommitIndex` Git reverse-pull).

Once `hier_config` models vendor-neutral configurations (`NeutralConfig` + `DeviceConfig`), multi-device control/dataplane state, demand-driven `LazySnapshot` hydration, and O(1) copy-on-write snapshot branches (see [Scaling to 1,000,000 Devices](million-device-scale.md) and [Topology Branching & Storage](branching-and-storage.md)), different engineering personas need to consume that network digital twin through idiomatic, zero-friction interfaces—without duplicating engine logic, bloating `pip install hier-config`, or touching `hier_config_core`.

This document consolidates the roadmap for all **five user and programmatic surfaces**—**Interactive Studio UI (`SafeHtml` SSR + Preact/TypeScript)**, **REST/OpenAPI (Axum)**, **gRPC + Apache Arrow Flight**, **Dual-Mode Python SDK**, and **MCP (`hier-config-mcp`)**—along with a flexible, open-source-friendly **pluggable security & deployment model**.

---

## 1. Unified Multi-Surface Architecture & Crate Boundaries

All surfaces call a **single transport-agnostic `ApplicationService`** (`(&Principal, Request)`) over `Arc<Network>` (`LazySnapshot`) or the content-addressed Snapshot Merkle DAG, so authorization, secret redaction, and query semantics never drift between the UI, REST/gRPC APIs, and MCP tools:

```text
+-------------------+  +-------------------+  +-------------------+  +-------------------+  +-------------------+
| Network Engineers |  | CI/CD Webhooks &  |  | Data & Analytics  |  | NetDevOps Python  |  | AI Agents & IDE   |
| (Browser Studio)  |  | GitHub / GitLab   |  | Polars / DuckDB / |  | Scripts & Pytest  |  | Copilots (Claude, |
|                   |  | Actions Runners   |  | Go / Rust Clients |  | Suites            |  | Cursor, AGY)      |
+---------+---------+  +---------+---------+  +---------+---------+  +---------+---------+  +---------+---------+
          |                      |                      |                      |                      |
   SafeHtml SSR + Preact  REST / OpenAPI 3.1     gRPC + Arrow Flight    Dual-Mode Python       Model Context
   (Axum / wasm32)       + SSE (Axum)           (Tonic, HTTP/2)       (PyO3 or Remote)       Protocol (MCP)
          |                      |                      |                      |                      |
          +----------------------+----------------------+----------+-----------+----------------------+
                                                                   |
                                                                   v
+-------------------------------------------------------------------------------------------------------------+
|                    `hier_config_server` / `hier_config_ui` (Reusable Axum Library + CLI)                    |
|  - Pluggable `tower::Layer` Auth Boundary (`none` localhost | `proxy-headers` | `bearer-token` | custom)    |
|  - Coarse Capability Extractor (`Principal { subject, ReadOnly | Mutate | Admin }`) + `--read-only` mode    |
|  - Shared `ApplicationService` (one implementation for Studio SSR/JSON routes, REST, gRPC, and MCP)         |
|  - Ephemeral Branch Lease Manager (`pr/<repo>#<id>`, `agent/<session>`) & CoI Query Router                  |
|  - Secret Redaction Gate (`SecretValue` never serialized raw over HTTP/UI/MCP) + Structured Audit Logs      |
+-------------------------------------------------------------------------------------------------------------+
                                                                   |
                                                                   v
             [Local `Arc<Network>` (`LazySnapshot`) OR Snapshot Merkle DAG (PostgreSQL + S3 / SQLite)]
```

### Crate Packaging (Zero Impact on Core & Python Wheels)

| Crate / Binary | Role | Key Dependencies |
|---|---|---|
| `crates/hier_config_viz` *(shipped)* | Pure-Rust `VisualGraph` scene IR, 6 semantic lenses, symmetry folding, Cone-of-Influence subgraph extraction, Mermaid/DOT/SVG exporters. | `hier_config_ir`, `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions` |
| `crates/hier_config_server` *(shipped; gRPC/Flight planned)* | Reusable **library crate** (`pub fn build_router(...) -> axum::Router`) + `hier-config-server` binary exposing REST/OpenAPI 3.1, SSE, SARIF, `/mcp` + `mcp-stdio`, and shared `ApplicationService` (with `tonic` + `arrow-flight` planned as opt-in features). | `axum`, `tower`, `tokio`, `hier_config_questions` |
| `crates/hier_config_ui` *(shipped; `wasm32` planned)* | Zero-Leptos `SafeHtml` SSR + strict TypeScript/Preact + `flatbush` Canvas2D Studio UI (`hier-config-ui` binary). Excluded from default Python wheel builds; standalone `wasm32` browser sandbox remains planned. | `hier_config_viz`, `hier_config_server` (shared service) |
| `hier_config_core` *(untouched)* | Remains an immutable, zero-dependency syntax/remediation foundation; `pip install hier-config` stays minimal (`pydantic` only). | None |

### Personas & Protocol Fit

| Surface | Target Persona | Primary Strength |
|---------|----------------|------------------|
| **Interactive Studio UI (`hier-config-ui` / `hcfg serve`)** | Network engineers troubleshooting outages, reviewing changes, onboarding onto fabrics | Multi-layer `flatbush` Canvas2D topology explorer, Reachability Studio, linked `NeutralConfig` ↔ `HConfig` ↔ `ResidualConfig` provenance explorer, and click-to-fail what-if staging |
| **REST / OpenAPI 3.1 (Axum) + SSE** | GitHub Actions, GitLab CI, web portals, `curl` / Terraform providers | Universal HTTP/JSON ergonomics, async job SSE progress streams, and native **SARIF v2.1.0** + Markdown PR check artifacts |
| **gRPC (Protobuf v3) + Apache Arrow Flight** | Platform services, collectors, data science notebooks (Polars, DuckDB, Pandas) | Strictly typed low-latency RPCs + multi-GB/s zero-copy columnar streaming for million-row RIB/reachability tables |
| **Dual-Mode Python SDK (`hier_config`)** | Network reliability engineers, pytest suites, Jupyter users | Write verification code once: runs in-process via PyO3 on local fixtures or remotely against a 1M-device branch |
| **MCP Server (`hier-config-mcp`)** | Autonomous & human-in-the-loop AI coding/ops agents | Guardrailed what-if branching, pre-change blast-radius proofs, and lossless CLI remediation generation |

---

## 2. Open-Source Security, Pluggable Auth & Deployment Model

An open-source infrastructure tool should **not** force adopters into a monolithic built-in user database or opinionated RBAC engine. Instead, `hier_config_server` and `hier_config_ui` treat authentication and authorization as a **pluggable `tower` boundary** with safe defaults out of the box.

### 2.1 Zero-Database Built-In Auth Modes

Ship exactly **three lightweight auth modes** in the default binary:

1. **`none` (default, `127.0.0.1` localhost-only):**
   - Gives zero-friction local DX (`hier-config ui ./snapshots/dc1`).
   - Refuses to bind to `0.0.0.0` or non-loopback interfaces unless `--allow-insecure-bind` or an explicit auth mode is configured.
2. **`proxy-headers` (recommended production pattern):**
   - Delegates AuthN/SSO to an identity-aware reverse proxy (`oauth2-proxy`, Pomerium, Authelia, Envoy, Cloudflare Access, Tailscale, or corporate OIDC/mTLS gateways).
   - Reads configurable identity/group headers (defaulting to `X-Forwarded-User` and `X-Forwarded-Groups`) **only** when `--trust-proxy-headers` is explicitly enabled, with an optional `--trusted-proxy-cidr` allowlist so direct clients cannot spoof headers.
3. **`bearer-token` (CI/CD & automation):**
   - Validates static or hashed API tokens supplied via environment variables or a token file, each mapped to a coarse capability tier.
   - *(Optional future Cargo feature `--features oidc`)*: native OIDC/JWT validation kept strictly opt-in so default builds carry zero IdP dependency weight.

### 2.2 Coarse 3-Tier Capabilities (Instead of Full RBAC)

Rather than maintaining users, roles, and ACL tables inside the server, every request resolves to a lightweight `Principal { subject: String, capability: Capability }` extractor with three static tiers:

| Capability | Permitted Operations |
|---|---|
| **`ReadOnly`** | Browse topology and `VisualGraph` lenses, run read-only `Network` questions (`trace`, `reachability`, `bgp_rib`, `audit`), inspect redacted `NeutralConfig` and `semantic_diff`. |
| **`Mutate`** | Upload snapshots/overlays, fork ephemeral branches (`pr/*`, `agent/*`), run `merge()`, `translate_to()`, `StagedNetwork` what-if changes, and generate `WorkflowRemediation` patches. |
| **`Admin`** | Manage snapshot caches, branch GC/TTL policies, and server lifecycle endpoints. |

In addition, a global **`--read-only` flag** disables all mutating routes at the Axum router level and automatically hides write/staging controls in the Studio UI.

### 2.3 Composable Library Escape Hatch (Zero-Fork Enterprise Integration)

Because `hier_config_server` and `hier_config_ui` export their Axum routers as Rust library crates:

```rust
// Enterprise adopter wraps the OSS router with custom mTLS, OPA/Cedar, or internal SSO
// in a ~50-line binary without forking hier_config:
let app = hier_config_server::build_router(state)
    .merge(hier_config_ui::build_router(ui_state))
    .layer(my_corp_oidc_and_opa_layer);
```

Because both REST handlers and Studio UI routes delegate to the same `ApplicationService(&Principal, Request)`, any custom `tower::Layer` that inserts a `Principal` protects the entire API and UI uniformly.

### 2.4 Non-Negotiable Baseline Guardrails

Even with `auth=none` or `proxy-headers`, the server enforces high-trust defaults:

- **No raw secrets over the wire:** `SecretValue` fields remain redacted in all JSON/Arrow/UI/MCP responses by default.
- **Path sandboxing & upload caps:** Snapshot directory roots are canonicalized and sandboxed against path traversal; request body sizes and concurrent query limits are bounded.
- **Safe browser defaults:** CORS is disabled by default (opt-in via `--cors-allow-origin`), and any cookie-based flows enforce `SameSite=Lax`/`Strict` and CSRF checks on mutations.
- **Structured audit logging (`tracing`):** Every request emits structured JSON logs (`subject`, `capability`, `action`, `branch`/`snapshot`, `duration_ms`, `status`) so adopters plug directly into their existing SIEM.
- **Explicit deployment documentation:** Ship a `SECURITY.md` / server deployment guide clearly stating the trust model (*"designed for localhost or behind your existing identity-aware proxy / service mesh"*) with copy-paste `oauth2-proxy`, Caddy, and Nginx reverse-proxy snippets.

---

## 3. Interactive Network Studio UI (`SafeHtml` SSR + Strict TypeScript/Preact + `Flatbush` Canvas2D)

While code-first workflows excel in CI/CD and automation, **network engineers troubleshooting an outage, reviewing a firewall change, or onboarding onto a complex fabric need an interactive visual studio**.

### Why `SafeHtml` SSR + Codegen TypeScript/Preact + TypedArray Canvas2D

- **Single source of truth for types (zero schema drift):** Rust `utoipa` OpenAPI specs (`export_openapi`) and `schemas/neutral_config.v1.schema.json` generate strict TypeScript types (`api.d.ts`, `neutral_config.d.ts`) consumed by `crates/hier_config_ui/web/`, while server-side HTML shells use compile-time XSS-safe `SafeHtml` with zero heavy SSR framework dependencies.
- **Dual deployment modes:**
  - **Local / Enterprise Studio (`hier-config-ui` / `hcfg serve`, shipped):** A single binary embeds an Axum server backed directly by `Arc<Network>` and `FleetRoutingSkeleton`. Opening a 4,600+ device directory starts in milliseconds, hydrating transit cones on demand as the engineer clicks, filters, or traces.
  - **Air-Gapped Browser Sandbox (`wasm32-unknown-unknown`, Wave 5):** Compiles the core verification crates and Studio frontend into a static WebAssembly bundle so engineers can drag-and-drop 1–50 configs into a local browser tab with zero backend server and zero data leaving their laptop.
- **Bounded browser memory at fleet scale:** Structure-of-Arrays `GraphBuffer` (`Float32Array`/`Uint32Array`) indexed by `flatbush` 2D R-trees, `@tanstack/virtual-core` virtualized tables, and `@preact/signals` 20-entry LRU caches prevent DOM and GPU canvas blowups across 4,600+ device topologies and 100,000+ RIB rows.

### 3.1 Interactive Multi-Layer Topology Explorer

Built directly on top of the `VisualGraph` scene IR and 6 semantic lenses defined in [Topology Visualization](topology-visualization.md), rendered via a `flatbush`-indexed **Canvas2D compound force-directed/layered viewport** paired with Preact signal inspector panels:

- **Composable Relationship Lenses:**
  - **L1 & Interfaces:** Physical links, LAG/port-channel bundles, MLAG/vPC peer-links, speed/MTU mismatches, and live `FactBundle` operational state (`up`/`down`/optics warnings).
  - **L2 & Spanning Tree (STP/RSTP/MSTP):** Per-VLAN selector highlighting the elected **root bridge**, **root ports**, **designated ports**, and **blocked/alternate ports** (dashed amber edges), plus L2 broadcast-domain containers clipped at L3 SVI/routed boundaries.
  - **L3 & Routing Protocols (BGP / OSPF / IS-IS / EIGRP):** BGP view grouping by `ASN` (`eBGP` vs. `iBGP`, RR hierarchies, `BgpSessionCompatibility` status colors); IGP view coloring OSPF areas and IS-IS L1/L2 domains with link costs and timer-mismatch badges.
  - **VRF, MPLS, Multicast & EVPN/VXLAN Overlays:** Per-VRF plane filter showing VTEP tunnels, L2/L3 VNIs, inter-VRF Route-Target leaking (`import_rt` ↔ `export_rt`), and multicast/MVPN replication trees.
  - **Security Zones, ACLs & NAT:** Zone-to-zone policy matrices, ACL attachment choke points badged with shadowed-rule counts, and DNAT/SNAT/VIP translation boundaries.
  - **Epistemic Trust & Operational Drift:** Colors nodes by `EpistemicVerdict` (**Proven** = green, **Conditional** = amber, **Unverifiable** = red) and overlays live LLDP/BMP drift.
- **Click-to-Explore Relationship Drawer:** Clicking a BGP edge, interface, or folded symmetry card (`DC Leaves (×120)`) opens side-by-side peer parameters, applied policies, snowflake diffs, and source CLI stanzas.
- **Live Lazy-Hydration Telemetry Pill:** Displays real-time `LazySnapshotStats` (`Hydrated: 12 / 5,000 devices • Tier 1 • 9 ms`).

### 3.2 Linked 3-Pane `NeutralConfig` & Provenance Explorer

1. **Structured IR Navigator:** Collapsible tree and typed tables for all 10 `NeutralConfig` domains (`system`, `vrfs`, `interfaces`, `routing`, `policy`, `switching`, `security`, `overlays`, `services`, `management`) plus Ring 2 `VendorExtension` data.
2. **Original Vendor CLI (`HConfig`) Pane:** Syntax-highlighted source configuration.
3. **`ResidualConfig` & Unknowns Pane:** Unmodeled vendor commands grouped by `ResidualCategory` and `ResidualImpact` (`Critical`, `Warning`, `Benign`), explaining *why* a device's `EpistemicVerdict` is `Proven`, `Conditional`, or `Unverifiable`.
- **Bidirectional Cross-Highlighting** between IR nodes and source CLI lines, plus an optional **Live Cross-Vendor Codec Preview** (`translate_to(target_platform)`) with `semantic_diff()` and residual callouts.

### 3.3 Interactive Question Workbench & Visual Traceroute

- **Schema-Driven Question Builder:** Autocompleting inputs for glob node selectors (`fw-*`, `spine-*`), VRFs, interfaces, filter names, `Packet` builders, and symbolic `Traffic` constraints, plus a **"Copy as Code"** button emitting the exact equivalent Python (`Network`), Rust (`Network`), or CLI snippet.
- **Visual Traceroute & Policy-Path Playback:** Click *Origin Node* → *Destination IP / Port* to isolate the **Cone-of-Influence subgraph**, animate forward and stateful reverse ECMP branches, show per-hop VRF lookups, NAT 5-tuple rewrites, matched ACL/zone-policy rule indices, asymmetric return-path warnings, minimal enforcement cut-sets, and path-scoped `EpistemicVerdict`.
- **Virtualized `AnswerTable` Grid:** 100,000+ RIB/route rows with instant sorting/filtering, row-to-graph hover highlighting, and JSON/CSV/Parquet export.

### 3.4 "What-If" Change Sandbox & Fleet Health Dashboard

- **Click-to-Fail Chaos Toggles & Inline Patch Staging** (`Network::stage()`, `Network::stage_cli()`, `StagedNetwork::diff_reachability()`): Right-click any link/device to simulate failure or stage a CLI/`NeutralConfig` edit, view newly permitted (green) vs. regressed (red) flows, run `staged.audit(suite)`, and preview minimal `WorkflowRemediation` + rollback CLI side-by-side (hidden automatically under `--read-only` or `ReadOnly` capability).
- **Fleet Health Dashboard:** Visual `SiteSymmetryReport` cohort cards + snowflake drill-down, `ResiliencyScannerQuestion` & `ControlPlaneSecurityQuestion` ranked findings, and an Unknowns coverage heatmap.
- **Large-Graph Smoothness:** Server-side `VisualGraph` symmetry folding & CoI pruning keeps browser viewports under ~50–300 visible elements; every lens, zoom target, question, and trace flow is **URL-addressable** for sharing deep links in Slack or MRs.

---

## 4. REST / OpenAPI 3.1 (Axum) & CI/CD Pull-Request Gates

CI/CD runners (GitHub Actions, GitLab CI, Jenkins) and ticketing webhooks favor stateless HTTP/JSON with bearer tokens and OpenAPI 3.1 client generation (`utoipa` + Axum).

### Core REST Endpoints

| Method & Path | Capability | Purpose |
|---------------|------------|---------|
| `POST /api/v1/query` | `ReadOnly` | Stateless commit-addressed query (see Section 9.5) against any local snapshot or `ArtifactBundleRef`. |
| `POST /api/v1/branches` | `Mutate` | Fork an ephemeral branch (e.g., `pr/dc-fabric#892` from `intended/composite` with `ttl_seconds: 3600`). |
| `POST /api/v1/branches/{branch}/overlays` | `Mutate` | Upload modified IaC snippets or `NeutralConfig` JSON payloads; validates Ownership Manifests synchronously. |
| `POST /api/v1/branches/{branch}/checks` | `ReadOnly` | Trigger three-way syntax + semantic verification (`intended -> pr` and `production -> pr`). Returns `202 Accepted` with job URL if shard convergence is required, or `200 OK` immediately when `routing_inputs_hash` short-circuits. |
| `GET /api/v1/jobs/{job_id}/events` | `ReadOnly` | **Server-Sent Events (SSE)** stream emitting real-time phase progress (`lowering`, `ownership_check`, `coi_hydration`, `bdd_diff`, `completed`). |
| `GET /api/v1/checks/{check_id}/sarif` | `ReadOnly` | Download findings as **SARIF v2.1.0** for native inline annotations on GitHub Code Scanning / GitLab Merge Requests. |
| `GET /api/v1/checks/{check_id}/remediation` | `ReadOnly` | Download per-device `WorkflowRemediation` CLI scripts, rollback scripts, and `remediation_netconf_xml()` / `remediation_json()` bundles. |

### Native CI/CD Gate Workflow

```text
  PR Opened (#418 editing `edge-fw-01` ACL for 198.51.100.10/32)
       |
       v
  1. POST /api/v1/branches {"name": "pr/sec-policy#418", "from": "intended/composite"}
       |
       v
  2. POST /api/v1/branches/pr%2Fsec-policy%23418/checks
       - Ownership check: PASS (matches `ip access-list extended EDGE_*`)
       - `routing_inputs_hash` unchanged -> 0 ms FIB reuse
       - `FilterLineReachabilityQuestion`: FAIL (line 40 shadowed by line 20 for 203.0.113.0/24)
       - `DifferentialReachability`: PASS (only intended TCP/443 flow from 192.0.2.0/24 added)
       - `WorkflowRemediation`: Generates 3-line Cisco IOS CLI delta + 3-line rollback
       |
       v
  3. Upload `/sarif` -> Inline annotation on line 40 of PR diff + Markdown blast-radius comment
```

---

## 5. gRPC (Protobuf v3) + Apache Arrow Flight

### Control & Mutation RPCs (`hier_config.v1.SnapshotService`)

```protobuf
syntax = "proto3";
package hier_config.v1;

service SnapshotService {
  // O(1) copy-on-write branch creation from `production` or `intended/composite`.
  rpc ForkBranch(ForkBranchRequest) returns (BranchInfo);

  // Applies partial IaC snippets or vendor HConfig texts under Ownership Manifest checks,
  // returning the new commit hash plus per-device WorkflowRemediation & rollback lines.
  rpc ApplyCandidateChange(ApplyCandidateChangeRequest) returns (ApplyCandidateChangeResponse);

  // Executes concrete hop-by-hop packet trace with ECMP, NAT, PBR, and zone-firewall detail.
  rpc Traceroute(TracerouteRequest) returns (TracerouteResponse);

  // Evaluates a declarative NetworkAuditSuite and differential reachability gate.
  rpc EvaluateAuditGate(EvaluateAuditGateRequest) returns (AuditGateReport);
}
```

### Zero-Copy Tabular Streaming with Apache Arrow Flight

At 1,000,000 devices, tabular questions like `RoutesQuestion`, `BgpRibQuestion`, `LpmRoutesQuestion`, `EvpnRibQuestion`, or all-pairs `ReachabilityQuestion` can yield **10M–500M rows**. Exposing `AnswerTable` directly as **Apache Arrow RecordBatches** over **Arrow Flight (`FlightService`)** on the same HTTP/2 port:

1. **Direct Columnar Materialization in Rust:** Writes interned dictionary/binary columns straight into contiguous Arrow buffers without intermediate row structs.
2. **Parallel Partitioned `FlightEndpoint` Streams:** `GetFlightInfo` returns $K$ tickets pointing directly to dataplane shards for wire-speed parallel pulls.
3. **Zero-Copy Analytics in Polars & DuckDB:**

```python
import pyarrow.flight as flight
import polars as pl

client = flight.connect("grpc+tls://192.0.2.10:50051")
descriptor = flight.FlightDescriptor.for_command(
    b'{"branch": "production", "question": "bgp_rib", "prefix": "198.51.100.0/24"}'
)
info = client.get_flight_info(descriptor)
reader = client.do_get(info.endpoints[0].ticket)

df = pl.from_arrow(reader.read_all())
print(df.group_by("origin_as").len())
```

---

## 6. Dual-Mode Python SDK (`hier_config`)

The **Dual-Mode Python SDK** introduces a unified `SnapshotHandle` protocol implemented by both the existing in-process PyO3 `Network` / `NetworkSnapshot` and a lightweight `RemoteSnapshot` client:

```python
from hier_config import NetworkSnapshot, assert_all_flows_accepted

def verify_dmz_https_policy(snapshot: NetworkSnapshot) -> None:
    """Identical verification logic runs locally in pytest OR remotely on 1M devices."""
    ans = snapshot.reachability(
        src_ips=["192.0.2.0/24"],
        dst_ips=["198.51.100.10/32"],
        ip_protocols=[6],
        dst_ports=[443],
    )
    res = assert_all_flows_accepted(ans)
    assert res.passed, res.failure_summary()

# Mode 1: Local in-process PyO3 execution (unit tests, small labs, air-gapped CLI)
local_snap = NetworkSnapshot()
verify_dmz_https_policy(local_snap)

# Mode 2: Remote branch execution against `hier_config_server`
# Uses gRPC/Arrow Flight via `hier-config[remote]`, or stdlib HTTPS fallback
with NetworkSnapshot.connect(
    "https://192.0.2.10:8443",
    branch="intended/composite",
    ephemeral_fork=True,
) as remote_snap:
    remote_snap.apply_remediation_overlay("edge-fw-01", candidate_hconfig)
    verify_dmz_https_policy(remote_snap)
```

- **Base `hier-config` wheel:** Zero new runtime dependencies (`pydantic` only); basic REST transport uses Python stdlib `urllib.request` / `http.client`.
- **Optional `hier-config[remote]` extra:** Adds `grpcio` and `pyarrow` for Arrow Flight DataFrame streaming.

---

## 7. Model Context Protocol Server (`hier-config-mcp`)

Exposing `hier_config` through a dedicated **Model Context Protocol (MCP)** server (`hier-config-mcp`, supporting both `stdio` for local IDEs and Streamable HTTP behind the same pluggable `tower` auth boundary) turns the deterministic Rust engine into a **mathematical safety harness for AI agents**.

### MCP Tools & Resources

| MCP Primitive | Name | Capability | Agent Capability & Built-In Guardrail |
|---------------|------|------------|---------------------------------------|
| **Resource** | `hierconfig://branches/{branch}/summary` | `ReadOnly` | Read-only topology overview, platform counts, `structure_usage` hygiene, and active audit suite status (all `SecretValue` credentials redacted). |
| **Tool** | `resolve_network_endpoint` *(shipped)* | `ReadOnly` | Resolves hostnames, interface IPs, SVIs, VIPs, or prefixes across VRFs with explicit ambiguity reporting. |
| **Tool** | `trace_packet_bidirectional` *(shipped)* | `ReadOnly` | Runs concrete forward + stateful reverse `TracerouteEngine` over uncapped transit cones, returning per-hop FIB, NAT, PBR, ACL/zone rule provenance, and `AsymmetricFirewallDrop` diagnostics. |
| **Tool** | `verify_reachability_symbolic` *(shipped)* | `ReadOnly` | Executes 336-bit ROBDD symbolic reachability and summarizes permitted/denied spaces into disjoint header cubes (`summarize_header_space`). |
| **Tool** | `verify_bgp_session_reachability` *(shipped)* | `ReadOnly` | Proves bidirectional `TCP/179` transport reachability, TTL/GTSM budget, and auth/AF compatibility between BGP peers. |
| **Tool** | `diff_reachability_whatif` *(shipped)* | `Mutate` | Evaluates ephemeral link/node failure or candidate config overrides and returns exact increased/decreased reachability witnesses. |
| **Tool** | `scan_credentials` *(shipped)* | `ReadOnly` | Scans vendor config text for unredacted raw credentials and placeholder tokens (`$HC_HMAC$`, `$HC_ENC$`, `$HC_REF$`) without disclosing secret values. |
| **Tool** | `export_residual_agent_bundle` *(shipped)* | `ReadOnly` | Exports a privacy-safe, Pareto-ranked structural residual & diagnostic agent bundle (zero customer IPs, hostnames, or secrets) with synthetic CLI & scenario reproducers. |
| **Tool** | `propose_and_verify_change` *(planned)* | `Mutate` | Extends `diff_reachability_whatif` with Compliance Diamond (`running`/`future`/`post_rollback`), `ChangeEnvelopePolicy` budget gating, and signed Verification Receipts. |

### Closed-Loop Agent Self-Correction Pattern

1. **Inspect:** Agent calls `trace_and_explain_flow` on `production` to see why `192.0.2.25 -> 198.51.100.10:8443` fails (`denied_in` on `dc1-fw-01` zone policy `UNTRUST_TO_DMZ`).
2. **Branch & Propose:** Agent forks `agent/ticket-904` and proposes a `ZonePolicyRule` permitting `192.0.2.0/24 -> 198.51.100.0/24` TCP/8443.
3. **Catch Over-Broad Scope:** `propose_and_verify_change` returns `increased_reachability` witness `192.0.2.99 -> 198.51.100.50:8443`, flagging a `NetworkAuditSuite` violation (`PCI_CARDHOLDER_SUBNET_ISOLATION`).
4. **Refine & Emit Verified CLI:** Agent narrows `dst_prefixes` to `198.51.100.10/32`, re-verifies (`audit_passed: true`, `shadowed_lines: 0`), and presents exact remediation + rollback CLI and a diff certificate for human review.

---

## 8. Virtual Traceroute & Firewall Policy-Placement Awareness (API / UI / MCP)

| Surface | Entry Point | Core Workflow |
|---------|-------------|---------------|
| **REST / gRPC API** | `POST /api/v1/branches/{branch}/policy-path` (`PolicyPathService.AnalyzeTrafficPath`) | Accepts `(src, dst, protocol, port, optional L7 URL/FQDN, include_ecmp, include_failover)` and returns the ordered hop graph, every **enforcement point** (stateful firewalls, L3 ACLs, cloud SGs/NACLs/UDRs, NAT/VIP translations), `(ingress_zone -> egress_zone, VRF, pre-NAT vs. post-NAT 5-tuple)`, verdict, and `EpistemicVerdict`. |
| **Interactive Studio UI** | Reachability Studio & Policy-Placement lens | Renders all ECMP and asymmetric return paths overlaid on `VisualGraph`, highlights every firewall enforcement hop with zone pairs and NAT rewrites, flags **shadowed / bypassable** enforcement points, and supports click-to-preview `ZonePolicyRule` / ACL edits in a staged overlay. |
| **MCP Tool (`hier-config-mcp`)** | `analyze_firewall_policy_placement` | Returns the minimal set of firewalls, zones, VRFs, and translated `(src, dst, service)` tuples required to permit or block a flow—plus **what-if verification** on an ephemeral branch before emitting vendor CLI. |

Key policy-placement checks: **multi-path & $N-1$ failover completeness**, **pre-NAT vs. post-NAT 5-tuple tracking**, **bidirectional asymmetric return-path detection**, and **minimal enforcement cut-set recommendations** with `UnknownsLedger` confidence.

---

## 9. Demand-Driven Branch & Commit Query Service ("Working in Reverse")

Rather than eagerly parsing every commit on push, `hier_config_server` starts from the **Question** and the **Commit Coordinate** (`ArtifactBundleRef`) and pulls only the minimal dependency cone on demand:

```mermaid
flowchart LR
    Q["Engineer / CI / MCP / UI Query\n(Question + ArtifactBundleRef\nbranch@commit_sha)"] --> IDX["1. Commit Tree & Incremental Index\n(git diff-tree O(k) delta vs. parent)"]
    IDX --> PLAN["2. Reverse Dependency Planner\n(Classify Question -> Cost Tier 0..3)"]
    PLAN -->|Tier 0: Single-Node Policy| T0["Fetch k Config Blobs Only\n(Zero Topology / Zero RIB)"]
    PLAN -->|Tier 1: Adjacency / L2| T1["Fetch Target + 1-Hop Peers\n+ Scoped LLDP/Oper Facts"]
    PLAN -->|Tier 2: Scoped Flow / Trace| T2["IP Index -> Source/Sink ->\nRouting CoI Wavefront Hydration"]
    PLAN -->|Tier 3: Differential / Fleet| T3["Merkle Rollup Diff ->\nRecompute Dirty Shards Only"]
    T0 & T1 & T2 & T3 --> CAS["Content-Addressed BLAKE3 Cache\n(Shared Across All Branches & Commits)"]
    CAS --> ANS["AnswerTable + EpistemicVerdict\n+ Commit-Pinned Receipt"]
```

### 9.1 Multi-Source Commit Coordinates (`ArtifactBundleRef`)

```json
{
  "configs":   { "source": "git://github.com/org/network-configs.git", "ref": "feat/fw-912", "commit": "e4a91c8" },
  "inventory": { "source": "git://github.com/org/netbox-export.git",   "ref": "main",        "commit": "71b02d4" },
  "topology":  { "source": "s3://net-facts/prod/lldp-l1",              "snapshot_id": "2026-12-17T08:00:00Z" },
  "facts":     { "source": "s3://net-facts/prod/arp-bmp-dns",          "snapshot_id": "2026-12-17T08:00:00Z" }
}
```

Callers may pass just `branch="feat/fw-912"` and receive exact resolved SHA/timestamp digests in response metadata for deterministic replay. Zero-clone blob fetching (`git --filter=blob:none`, GitHub/GitLab raw-blob APIs, S3 range GETs) avoids checking out untouched files.

### 9.2 Incremental `CommitIndex` (`O(k)` Delta) & Four-Tier Pull Execution

A lightweight `CommitIndex` (~2–4 MiB per 10,000 devices) indexes `hostname -> (blob_sha, platform, site, role)`, `ip_prefix -> (node_id, vrf, iface)`, 1-hop neighbors, and `(routing_inputs_hash, policy_inputs_hash)`. On a new commit changing 3 of 50,000 files, only those 3 blobs are fetched and indexed (`< 15 ms`).

| Cost Tier | Example Questions | Artifacts Pulled on Demand | Target Latency (Cold Commit) |
| :--- | :--- | :--- | ---: |
| **Tier 0: Node-Local Syntax & Policy** | `test_filters`, `filter_line_reachability`, `search_filters`, `unused_structures`, `nat_rules(nodes=...)` | Only the $k$ matched config blobs (+ referenced Panorama/FortiManager templates) | **5 – 25 ms** |
| **Tier 1: Neighborhood & Sessions** | `bgp_session_compatibility`, `ospf_session_compatibility`, `stp_topology`, `mlag_properties` | Target $k$ nodes + 1-hop neighbors + scoped `lldp` / `interface_state` facts | **20 – 80 ms** |
| **Tier 2: Scoped Path & Policy Placement** | `traceroute`, `bidirectional_traceroute`, `reachability(src, dst)`, `analyze_firewall_policy_placement` | Resolve `src`/`dst` via `CommitIndex` -> Domain Border Summaries -> hydrate 50–500 CoI transit nodes only | **50 – 250 ms** |
| **Tier 3: Differential Gate & Fleet Sweeps** | `differential_reachability`, `differential_routes`, `detect_loops`, fleet `NetworkAuditSuite` | Walk Merkle rollup diff; reuse unchanged cached FIBs; reconverge only dirty routing shards | **50 – 400 ms** *(incremental)* |

### 9.3 Content-Addressed `BLAKE3` Caching & Stateless Query API

Internal memoization caches are keyed by **artifact `BLAKE3` digests** (`NeutralDevice(blob_sha, mode)`, `CanonicalAclBdd(acl_sha, og_sha)`, `ConvergedShardRib(...)`), so 30 concurrent feature branches share 99.9% warm cache entries.

```bash
curl -X POST https://twin.corp.example/api/v1/query \
  -H "Authorization: Bearer $TOKEN" \
  -d '{
    "bundle": {
      "configs": { "ref": "pr/sec-policy#418", "commit": "938bb13b" },
      "facts":   { "snapshot_id": "production/latest" }
    },
    "question": "reachability",
    "params": {
      "src_ip": "10.42.1.0/24",
      "dst_ip": "198.51.100.20/32",
      "ip_protocol": "tcp",
      "dst_port": 443
    }
  }'
```

---

## 10. Phased Implementation Plan

| Phase | Status | Scope | Confidence | Effort | Key Deliverables |
|---|---|---|---|---|---|
| **Phase 1 — Shared Service Core, Pluggable Auth & Local Studio Shell** | **Shipped** | `crates/hier_config_server` (`ApplicationService`, `none` / `proxy-headers` / `bearer-token` auth, `--read-only`, audit/diag logging) + `crates/hier_config_ui` (zero-Leptos `SafeHtml` SSR + Preact/TS Studio shell, 3-pane `NeutralConfig` ↔ CLI ↔ `ResidualConfig` explorer, schema-driven Question Workbench). | **100%** | Done | Shipped in `hier_config_server` & `hier_config_ui` ([guide](../service-ui-and-mcp.md)). |
| **Phase 2 — Interactive Multi-Layer Topology Canvas, Reachability Studio & MCP** | **Shipped** | `crates/hier_config_viz` (`VisualGraph`, 6 lenses, symmetry/regex/ASN/MLAG folding) + Canvas2D compound force/layered viewport, Reachability Studio (bidirectional forward/return overlay, header-cube matrix, BGP session mode, 1-click Save-as-Assertion), and `/mcp` + `mcp-stdio` tools. | **100%** | Done | Shipped in `hier_config_viz`, `hier_config_server::mcp`, and `hier_config_ui`. |
| **Phase 3 — Interactive What-If Sandbox, CI/CD SARIF Gates & Fleet Dashboard** | **Shipped (Core)** | CoW `StagedNetwork` what-if staging, click-to-fail L1/node toggles, Fleet Health Dashboard, root-cause `AssertionFailureDiagnosis` cards, and SARIF v2.1.0 endpoints. *(Remaining: automated PR comment Mermaid/SVG diff bot & Compliance Diamond preview drawer.)* | **90%** | S–M | Core shipped; PR diff bot & Compliance Diamond UI tracked in Wave 1/3. |
| **Phase 4 — Air-Gapped WASM Bundle, Arrow Flight & Demand-Driven Git Service** | **Planned (Wave 3–5)** | Standalone `wasm32` zero-server drag-and-drop browser bundle, opt-in gRPC + Apache Arrow Flight columnar streaming, Dual-Mode Python `RemoteSnapshot`, Ed25519 Verification Receipts, and stateless `ArtifactBundleRef` / `CommitIndex` Git reverse-pull query service. | **80–88%** | M–L | Standalone WASM bundle, gRPC/Arrow Flight, Dual-Mode Python SDK, `ArtifactBundleRef` commit queries. |

---

## 11. Inferred Forwarding, Control-Plane & Operational-State UI Backlog

Device Explorer, Full Neutral Model Modal, and the Topology Node Inspector now lazily expose device-scoped forwarding tables (`RIB / FIB` covering Main RIB, BGP RIB, EVPN RIB, MPLS LFIB, MPLS TE / TI-LFA, SRv6 SID/Locator/Policy/TI-LFA, Multicast MFIB / RP / MVPN PMSI / EVPN SMET, and VRF leaks) and `Inferred State` (`inferred_arp_nd`, `ip_owners`, `unique_ip_assignments`, `adjacency_obstructions`, BGP/OSPF/IS-IS/EIGRP sessions, STP roles, FHRP, MLAG, VXLAN VNIs/Underlay, EVPN ESI DF, PBR, NAT, LB VIPs, SD-WAN SLA, NFV chains, and IPsec sessions).

The following **larger architectural or lower-confidence visual enhancements** remain tracked for future waves:

| Enhancement | Underlying Engine Data | Why Deferred / Architectural Scope | Target Wave |
|---|---|---|---|
| **Live Operational Fact-Bundle Ingestion & ARP/MAC Endpoint Locator UI** | `hier_config_topology::fact_bundle` (`OperationalFactBundle`, `ArpEntry`, `MacTableEntry`, `EndpointLocation`) + `hier_config_dataplane::bmp_store` (`BmpOracleDiff`) | Needs an authenticated fact-bundle upload/stream endpoint (`POST /api/v1/snapshots/{id}/facts`), snapshot overlay lifecycle, and a side-by-side *inferred vs. observed* diff view for ARP/ND, MAC tables, and BMP BGP feeds. | Wave 3 |
| **Interactive Multicast `(S, G)` Replication DAG Canvas Overlay** | `MulticastTreeQuestion` / `ReplicationDag` / `ReplicationHop` (`hier_config_dataplane::multicast::trace`) | Requires a Canvas2D tree-fanout renderer with `(source, group, phase)` selector controls, RPF-failure edge styling, PIM RP rendezvous badges, and MVPN PMSI tunnel annotations. | Wave 3 |
| **MPLS Flex-Algo, BIER BIFT & mLDP/P2MP Inspector** | `MplsDataplane.flex_algo` (`FlexAlgoTables`), `MplsDataplane.ldp_sessions` / `ldp_blackholes`, `MplsDataplane.multicast` (`MldpTree`, `RsvpP2mpResolvedTree`, `MlfibEntry`), `MulticastDataplane.bier` (`BierBiftEntry`, `BierCollision`, `BierBslMismatch`) | Needs dedicated `hier_config_questions` answer tables for Flex-Algo FADs/SPF, BIER BIFT, LDP blackholes, and P2MP MLFIB plus an MPLS-TE/Flex-Algo topology canvas lens. | Wave 3 |
| **EVPN / VXLAN Fabric Matrix & ESI Failover Simulator** | `VxlanUnderlayCheckResult` (`VxlanUnderlayAclBlock`, `VxlanUnderlayMtuViolation`, symbolic UDP-port dispositions), Type-3 IMET flood lists, `EvpnEsiDesignatedForwarder` | Needs an interactive VTEP×VTEP reachability/MTU heatmap matrix and click-to-fail PE simulation showing RFC 7432 DF re-election and Type-2/Type-5 reconvergence. | Wave 4 |
| **FHRP Split-Brain & STP Root-Bridge What-If Overlays** | `FhrpSplitBrainRecord` (`hier_config_topology::advanced`), `StpTopology` root/blocked ports, MLAG orphan-port resiliency findings | Needs dedicated split-brain anomaly highlighting and STP root-path / blocked-port visual affordances on the `l2_stp` lens. | Wave 4 |
| **Lazy Per-Device Capability Presence Badges** | Lightweight per-device summary of non-empty inferred tables (SRv6, Multicast, EVPN, Adjacency Obstructions) | Requires a fast, bounded per-device summary endpoint so sub-tabs can show non-zero counts or anomaly dots without triggering eager full-fleet convergence. | Wave 4 |
