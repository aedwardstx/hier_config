# Programmatic Service Exposure

Once `hier_config` models vendor-neutral configurations, multi-device control/dataplane state, and O(1) copy-on-write snapshot branches (see [Scaling to 1,000,000 Devices](million-device-scale.md) and [Topology Branching & Storage](branching-and-storage.md)), different engineering personas need to consume that network digital twin through idiomatic, zero-friction interfaces—without duplicating engine logic or touching `hier_config_core`.

This document specifies a unified, stateless/sharded Rust service crate (`hier_config_server`) and companion MCP binary (`hier-config-mcp`) exposing the snapshot DAG across **four programmatic surfaces**.

---

## 1. Unified Multi-Protocol Service Architecture

All four surfaces front the exact same content-addressed Snapshot DAG, Cone-of-Influence (CoI) hydrator, and `hier_config_questions` evaluators inside a single Tokio/Tonic/Axum process topology:

```text
+-------------------+  +-------------------+  +-------------------+  +-------------------+
| Data & Analytics  |  | CI/CD Webhooks &  |  | NetDevOps Python  |  | AI Agents & IDE   |
| Polars / DuckDB / |  | GitHub / GitLab   |  | Scripts & Pytest  |  | Copilots (Claude, |
| Go / Rust Clients |  | Actions Runners   |  | Suites            |  | Cursor, AGY)      |
+---------+---------+  +---------+---------+  +---------+---------+  +---------+---------+
          |                      |                      |                      |
  gRPC + Arrow Flight    REST / OpenAPI 3.1     Dual-Mode Python       Model Context
    (Tonic, HTTP/2)       + SSE (Axum)           (PyO3 or Remote)       Protocol (MCP)
          |                      |                      |                      |
          +----------------------+----------+-----------+----------------------+
                                            |
                                            v
+----------------------------------------------------------------------------------------+
|                                 `hier_config_server`                                   |
|  - AuthN/AuthZ (mTLS / OIDC JWT + Branch Namespace RBAC)                               |
|  - Ephemeral Branch Lease Manager (`pr/<repo>#<id>`, `agent/<session>`)                |
|  - Query Router: Point CoI Hydration (< 25 ms) vs. Sharded Epoch Execution             |
|  - Secret Redaction Gate (`SecretValue` stripped on all read/export RPCs by default)   |
+----------------------------------------------------------------------------------------+
                                            |
                                            v
         [Snapshot Merkle DAG (PostgreSQL + S3 / SQLite) + Sharded Dataplane Workers]
```

### Personas & Protocol Fit

| Surface | Target Persona | Primary Strength |
|---------|----------------|------------------|
| **gRPC (Protobuf v3) + Apache Arrow Flight** | Platform services, collectors, data science notebooks (Polars, DuckDB, Pandas) | Strictly typed low-latency RPCs + multi-GB/s zero-copy columnar streaming for million-row RIB/reachability tables |
| **REST / OpenAPI 3.1 (Axum) + SSE** | GitHub Actions, GitLab CI, web portals, `curl` / Terraform providers | Universal HTTP/JSON ergonomics, async job SSE progress streams, and native **SARIF v2.1.0** + Markdown PR check artifacts |
| **Dual-Mode Python SDK (`hier_config`)** | Network reliability engineers, pytest suites, Jupyter users | Write verification code once: runs in-process via PyO3 on local fixtures or remotely against a 1M-device branch |
| **MCP Server (`hier-config-mcp`)** | Autonomous & human-in-the-loop AI coding/ops agents | Guardrailed what-if branching, pre-change blast-radius proofs, and lossless CLI remediation generation |

---

## 2. gRPC (Protobuf v3) + Apache Arrow Flight

### Control & Mutation RPCs (`hier_config.v1.SnapshotService`)

Standard Protobuf v3 RPCs over HTTP/2 handle low-latency mutations, branch lifecycle, and point verification queries:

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

At 1,000,000 devices, tabular questions like `RoutesQuestion`, `BgpRibQuestion`, `LpmRoutesQuestion`, `EvpnRibQuestion`, or all-pairs `ReachabilityQuestion` can easily yield **10 million to 500 million rows**. Serializing 100 million BGP RIB entries into JSON or row-oriented Protobuf `AnswerRow` messages wastes gigabytes of CPU-bound UTF-8 formatting and client-side parsing.

By exposing `AnswerTable` directly as **Apache Arrow RecordBatches** over **Arrow Flight (`FlightService`)** on the same HTTP/2 port:

1. **Direct Columnar Materialization in Rust**: `hier_config_questions` writes interned columns (`node: Dictionary<Int32, Utf8>`, `vrf: Dictionary<Int16, Utf8>`, `prefix_addr: FixedSizeBinary(16)`, `prefix_len: UInt8`, `next_hop_ip: FixedSizeBinary(16)`, `as_path: List<UInt32>`, `local_pref: UInt32`) straight into contiguous Arrow buffers without intermediate row structs.
2. **Parallel Partitioned `FlightEndpoint` Streams**: Calling `GetFlightInfo` for `bgp_rib(branch="production", prefix="198.51.100.0/24")` returns $K$ `FlightEndpoint` tickets pointing directly to the $K$ dataplane shards, allowing analytical clients to pull columnar batches in parallel at wire speed.
3. **Zero-Copy Analytics in Python & SQL**: Data engineers query million-device routing state in milliseconds using Polars or DuckDB without loading the graph locally:

```python
import pyarrow.flight as flight
import polars as pl

client = flight.connect("grpc+tls://192.0.2.10:50051")
descriptor = flight.FlightDescriptor.for_command(
    b'{"branch": "production", "question": "bgp_rib", "prefix": "198.51.100.0/24"}'
)
info = client.get_flight_info(descriptor)
reader = client.do_get(info.endpoints[0].ticket)

# Zero-copy Arrow -> Polars DataFrame
df = pl.from_arrow(reader.read_all())
print(df.group_by("origin_as").len())
```

---

## 3. REST / OpenAPI 3.1 (Axum) & CI/CD Pull-Request Gates

CI/CD runners (GitHub Actions, GitLab CI, Jenkins) and external ticketing webhooks strongly favor stateless HTTP/JSON with standard bearer tokens and OpenAPI 3.1 client generation (`utoipa` + Axum).

### Core REST Endpoints

| Method & Path | Purpose |
|---------------|---------|
| `POST /api/v1/branches` | Fork an ephemeral branch (e.g., `pr/dc-fabric#892` from `intended/composite` with `ttl_seconds: 3600`). |
| `POST /api/v1/branches/{branch}/overlays` | Upload modified IaC snippets or `NeutralConfig` JSON payloads; validates Ownership Manifests synchronously. |
| `POST /api/v1/branches/{branch}/checks` | Trigger three-way syntax + semantic verification (`intended -> pr` and `production -> pr`). Returns `202 Accepted` with job URL if shard convergence is required, or `200 OK` immediately when `routing_inputs_hash` short-circuits! |
| `GET /api/v1/jobs/{job_id}/events` | **Server-Sent Events (SSE)** stream emitting real-time phase progress (`lowering`, `ownership_check`, `coi_hydration`, `bdd_diff`, `completed`). |
| `GET /api/v1/checks/{check_id}/sarif` | Download findings as **SARIF v2.1.0** for native inline annotations on GitHub Code Scanning / GitLab Merge Requests. |
| `GET /api/v1/checks/{check_id}/remediation` | Download per-device `WorkflowRemediation` CLI scripts, rollback scripts, and `remediation_netconf_xml()` / `remediation_json()` bundles. |

### Native CI/CD Gate Workflow

A complete GitHub/GitLab CI verification step requires zero local device configs or topology state in the git repo:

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

## 4. Dual-Mode Python SDK (`hier_config`)

Network engineers love `hier_config` because unit tests and scripts run locally right after `pip install hier-config` with zero infrastructure. At enterprise scale, those exact same verification assertions should run unchanged against a 1,000,000-device remote branch.

The **Dual-Mode Python SDK** introduces a unified `SnapshotHandle` protocol implemented by both the existing in-process PyO3 `NetworkSnapshot` and a lightweight `RemoteSnapshot` client:

```python
from hier_config import Flow, NetworkAuditSuite, NetworkSnapshot, assert_all_flows_accepted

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
# ... add_hconfig(...) ...
verify_dmz_https_policy(local_snap)

# Mode 2: Remote branch execution against enterprise `hier_config_server`
# Uses gRPC/Arrow Flight when installed via `hier-config[remote]`, or stdlib HTTPS fallback!
with NetworkSnapshot.connect(
    "https://192.0.2.10:8443",
    branch="intended/composite",
    ephemeral_fork=True,   # Creates auto-expiring CoW sandbox branch
) as remote_snap:
    remote_snap.apply_remediation_overlay("edge-fw-01", candidate_hconfig)
    verify_dmz_https_policy(remote_snap)
```

### Strict Dependency Hygiene

To honor Hard Rule #11 (`pydantic` remains the sole default runtime dependency of `hier-config`):

- **Base `hier-config` wheel**: Zero new runtime dependencies. Basic remote JSON/REST transport can even operate over Python's standard-library `urllib.request` / `http.client` if desired.
- **Optional `hier-config[remote]` extra**: Pulls in `grpcio` and `pyarrow` to unlock high-throughput Arrow Flight DataFrame streaming (`remote_snap.bgp_rib().to_arrow()`).

---

## 5. Model Context Protocol Server (`hier-config-mcp`)

AI coding and operations assistants frequently hallucinate vendor CLI negation syntax (`no` vs. `default` vs. `delete`) or propose firewall/BGP edits with unintended transitive blast radius. Exposing `hier_config` through a dedicated **Model Context Protocol (MCP)** server (`hier-config-mcp`, supporting both `stdio` for local IDEs and Streamable HTTP with OAuth2 for enterprise chatops) turns the deterministic Rust engine into a **mathematical safety harness for AI agents**.

### MCP Tools & Resources

| MCP Primitive | Name | Agent Capability & Built-In Guardrail |
|---------------|------|---------------------------------------|
| **Resource** | `hierconfig://branches/{branch}/summary` | Read-only topology overview, platform counts, and active audit suite status (all `SecretValue` credentials automatically redacted). |
| **Tool** | `fork_sandbox_branch` | Forks an isolated `agent/<session-id>` branch from `production` or `intended/composite` with a mandatory TTL. Agents **cannot** mutate `production` or `intended/*` refs. |
| **Tool** | `query_topology_and_ribs` | Runs scoped `edges`, `ip_owners`, `lpm_routes`, `bgp_rib`, `zone_policies`, or `virtual_servers` queries (e.g., finding which device owns `198.51.100.10` or advertises `203.0.113.0/24`). |
| **Tool** | `trace_and_explain_flow` | Runs concrete `traceroute` or `bidirectional_traceroute` (e.g., `192.0.2.25` -> `198.51.100.10:443`) returning structured per-hop FIB, NAT, ACL line, and stateful session decisions. |
| **Tool** | `propose_and_verify_change` | Accepts either a vendor CLI snippet *or* a `NeutralConfig` mutation on `agent/<session-id>`, computes `WorkflowRemediation` + `rollback_config`, runs `differential_reachability()` + `FilterLineReachabilityQuestion` + `NetworkAuditSuite`, and returns exact witness flows for any collateral traffic gained or lost. |

### Closed-Loop Agent Self-Correction Pattern

Instead of generating unverified CLI text directly for a human operator, an MCP-connected agent executes an iterative **propose -> prove -> refine** loop completely inside its sandbox branch:

1. **Inspect**: Agent calls `trace_and_explain_flow` on `production` to see why `192.0.2.25 -> 198.51.100.10:8443` is failing (`denied_in` on `dc1-fw-01` zone policy `UNTRUST_TO_DMZ`).
2. **Branch & Propose**: Agent forks `agent/ticket-904` and calls `propose_and_verify_change` adding a `ZonePolicyRule` permitting `192.0.2.0/24 -> 198.51.100.0/24` TCP/8443.
3. **Catch Over-Broad Scope**: `propose_and_verify_change` returns `increased_reachability` witness `192.0.2.99 -> 198.51.100.50:8443`, flagging a `NetworkAuditSuite` violation (`PCI_CARDHOLDER_SUBNET_ISOLATION` on `198.51.100.48/28`).
4. **Refine & Emit Verified CLI**: Agent narrows `dst_prefixes` to `198.51.100.10/32`, re-runs `propose_and_verify_change`, receives `audit_passed: true` + `shadowed_lines: 0`, and presents the human reviewer with the exact Fortinet FortiOS / Juniper Junos / Cisco IOS remediation commands, rollback script, and mathematical diff certificate.

---

## 6. Virtual Traceroute & Firewall Policy-Placement Awareness (API / UI / MCP)

A recurring operational bottleneck in large multi-firewall enterprises (hybrid cloud + campus + DC + WAN) is answering **"which firewalls, zones, VRFs, and NAT boundaries does traffic from `A` to `B` actually traverse—and where must policy be applied?"** before opening a firewall change ticket.

### Capabilities Across All Three Surfaces

| Surface | Entry Point | Core Workflow |
|---------|-------------|---------------|
| **REST / gRPC API** | `POST /v1/branches/{branch}/policy-path` (`PolicyPathService.AnalyzeTrafficPath`) | Accepts `(src, dst, protocol, port, optional L7 URL/FQDN, include_ecmp, include_failover)` and returns the full ordered hop graph, every **enforcement point** encountered (stateful firewalls, L3 ACLs, cloud SGs/NACLs/UDRs, NAT/VIP translations), the exact `(ingress_zone -> egress_zone, VRF, pre-NAT vs. post-NAT 5-tuple)` at each firewall, current verdict (`PERMIT` / `DENY` / `NO_ROUTE` + matching rule/line), and `EpistemicVerdict` confidence. |
| **Interactive Web UI** | Topology Viewer "Virtual Traceroute & Policy Placement" lens ([Topology Visualization](topology-visualization.md)) | Renders all ECMP and asymmetric return paths overlaid on the `VisualGraph`, highlights every firewall enforcement hop with its zone pair (`trust -> dmz`) and NAT rewrite callouts, flags **shadowed / bypassable** enforcement points (e.g., an ECMP branch or failover path that bypasses a firewall), and lets engineers click any hop to inspect the exact matching rule or preview a proposed `ZonePolicyRule` / ACL change in a forked branch. |
| **MCP Tool (`hier-config-mcp`)** | `analyze_firewall_policy_placement` | Gives AI agents and ChatOps bots a single structured call that returns the minimal set of firewalls, zones, VRFs, and translated `(src, dst, service)` tuples required to permit or block a requested flow—plus **what-if verification** on an ephemeral `fork()` branch before generating vendor CLI (`FortiOS`, `PAN-OS`, `Junos SRX`, `Cisco ASA/IOS`, AWS SG/NACL, Azure NSG, GCP Firewall). |

### Policy-Placement Intelligence (Beyond Basic Hop-by-Hop Traceroute)

1. **Multi-Path & Failover Completeness:** Traces *all* ECMP paths and optional $N-1$ link/node failover paths so policy isn't applied to only one active firewall in an active-active or dual-hub pair.
2. **Pre-NAT vs. Post-NAT Address Awareness:** Automatically reports the exact translated source/destination IPs and ports seen at *each* downstream firewall hop (critical when traffic crosses SNAT/DNAT/VIP/Twice-NAT boundaries).
3. **Asymmetric Return-Path Detection:** Runs bidirectional trace to catch stateful firewalls where forward traffic crosses `FW-A` but return traffic routes through `FW-B` (stateful drop risk).
4. **Minimal Cut / Choke-Point Recommendation:** Identifies which enforcement points form a complete cut across all forward paths (so operators know whether a single perimeter/hub firewall suffices or multiple distributed firewalls require synchronized rules), while noting any `Conditional` / `Unverifiable` hops from `UnknownsLedger`.
