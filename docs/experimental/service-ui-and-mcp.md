# Pure-Rust Service, Interactive Leptos UI & MCP

> **Experimental** — Pure-Rust downstream crates (`hier_config_viz`,
> `hier_config_server`, `hier_config_ui`) exposing a single-port Axum server
> with REST / OpenAPI 3.1, SSE, SARIF v2.1.0, Leptos SSR Studio UI, and layered
> Model Context Protocol (MCP) support.

## Architecture

| Crate | Purpose |
|---|---|
| `crates/hier_config_viz` | Zero-web-dependency `VisualGraph` scene IR, 6 semantic lenses, symmetry folding (`×N` + snowflake pop-out), Cone-of-Influence extraction, and Mermaid/DOT/SVG exporters. |
| `crates/hier_config_server` | Transport-agnostic `ApplicationService`, `SnapshotRegistry` (named `Arc<Network>` snapshots + TTL-evicted ephemeral `StagedNetwork` sessions + `ModelEvent` SSE broadcast), pluggable auth (`none`, `proxy-headers`, `bearer-token`), REST + OpenAPI 3.1 (`/api/v1/openapi.json`), SARIF v2.1.0, and MCP (`/mcp` + `mcp-stdio`). |
| `crates/hier_config_ui` | Reactive Rust + Leptos SSR Studio UI mounted at `/` on the exact same Axum router and auth boundary (`hier-config-ui` binary). |

---

## Quick Start

Launch the unified single-port Studio UI, REST API, and MCP endpoint with both
the `examples/` catalog and the `testdata/scenarios/native/` JSON scenario
catalog wired in:

```bash
cargo run --locked -p hier_config_ui --bin hier-config-ui -- \
  --examples-dir examples \
  --scenarios-dir testdata/scenarios/native \
  --enable-mcp
```

Then open `http://127.0.0.1:8080/` in your browser:

- `/` — Leptos SSR Studio UI (Topology Canvas & What-If Sandbox, 3-Pane
  Provenance Explorer, Schema-Driven Question Workbench, Fleet Health Dashboard)
- `/api/v1/openapi.json` — OpenAPI 3.1 specification
- `/api/v1/datasets` — Discoverable `examples/` and JSON scenario catalog
- `/mcp` — MCP Streamable HTTP endpoint (opt-in via `--enable-mcp`)

For headless API/MCP deployments without the UI binary:

```bash
cargo run --locked -p hier_config_server --bin hier-config-server -- \
  --examples-dir examples \
  --scenarios-dir testdata/scenarios/native \
  --enable-mcp
```

For local IDE MCP over `stdio` (zero listening ports):

```bash
cargo run --locked -p hier_config_server --bin hier-config-server -- \
  --examples-dir examples \
  --scenarios-dir testdata/scenarios/native \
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
3. **Declarative JSON Scenario Loader (`--scenarios-dir testdata/scenarios/native/`
   and `--scenario <file.json>`):** Parses `schema_version: 1` declarative JSON
   scenarios (`devices`, `layer1_edges`, `hosts`, `cloud` AWS/Azure/GCP,
   `firewall_manager` Panorama/FortiManager, `operational_facts`) into live
   `scenario:<stem>` snapshots and automatically exposes the scenario's `checks`
   as one-click **Preset Queries** in the Question Workbench.

---

## Semantic Visualization Lenses (`hier_config_viz`)

`GET /api/v1/snapshots/{id}/graph?lens=<lens>&fold=true&format=json|mermaid|dot|svg`
supports six semantic lenses:

- `l1_interfaces` — Physical L1 wiring and interface inventory
- `l2_stp` — L2 switching, MLAG peer-links, and per-VLAN STP root/blocked ports
- `l3_routing` — L3 adjacencies plus BGP, OSPF, and IS-IS session compatibility
- `vrf_evpn_multicast` — VRF overlays, VXLAN, GRE/IPsec tunnels, and SD-WAN
- `security_nat` — Security zones, ACL/NAT counts, and load-balancer VIPs
- `epistemic_trust` — Unknowns Ledger `Proven` / `Conditional` / `Unverifiable` heatmap

---

## Security & Reverse-Proxy Deployment

See `SECURITY.md` in the repository root for loopback bind guards, `SecretValue`
redaction, path sandboxing, `--read-only` enforcement, and `oauth2-proxy`,
Caddy, and Nginx deployment snippets.
