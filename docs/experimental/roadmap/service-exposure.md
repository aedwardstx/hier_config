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

---

## 7. Demand-Driven Branch & Commit Query Service ("Working in Reverse")

Traditional network verification engines operate **eagerly and forward**: a caller packages an entire snapshot archive (`configs/`, `hosts/`, `layer1_topology.json`, `isp_config.json`), uploads it (`init_snapshot`), and waits while the server parses *every* file, builds *every* L1/L2/L3 adjacency, converges *every* router's RIB/FIB, and compiles *every* ACL before answering a single question.

In an engineering organization with dozens of active branches, hundreds of daily Git commits, and separate repositories for configurations, inventory, and live operational facts, eager per-commit ingestion is inverted. Engineers want to ask a stateless question directly against any historical or candidate coordinate:

> *"On `intended-configs` branch `feat/dc2-fw-cleanup` at commit `938bb13b` (paired with `netbox-inventory@main` and last night's `production` LLDP/BMP facts), can `10.42.1.10` reach `198.51.100.20:443`, and did any ACL lines become shadowed?"*

To answer that in milliseconds without pre-building every commit, `hier_config_server` **works in reverse**—starting from the **Question** and the **Commit Coordinate**, and pulling only the minimal dependency cone of artifacts on demand.

```mermaid
flowchart LR
    Q["Engineer / CI / MCP Query\n(Question + ArtifactBundleRef\nbranch@commit_sha)"] --> IDX["1. Commit Tree & Incremental Index\n(git diff-tree O(k) delta vs. parent)"]
    IDX --> PLAN["2. Reverse Dependency Planner\n(Classify Question -> Cost Tier 0..3)"]
    PLAN -->|Tier 0: Single-Node Policy| T0["Fetch k Config Blobs Only\n(Zero Topology / Zero RIB)"]
    PLAN -->|Tier 1: Adjacency / L2| T1["Fetch Target + 1-Hop Peers\n+ Scoped LLDP/Oper Facts"]
    PLAN -->|Tier 2: Scoped Flow / Trace| T2["IP Index -> Source/Sink ->\nRouting CoI Wavefront Hydration"]
    PLAN -->|Tier 3: Differential / Fleet| T3["Merkle Rollup Diff ->\nRecompute Dirty Shards Only"]
    T0 & T1 & T2 & T3 --> CAS["Content-Addressed BLAKE3 Cache\n(Shared Across All Branches & Commits)"]
    CAS --> ANS["AnswerTable + EpistemicVerdict\n+ Commit-Pinned Receipt"]
```

### 7.1 Multi-Source Commit Coordinates (`ArtifactBundleRef`)

Real networks split artifacts across multiple systems moving at different cadences. Every read RPC, Arrow Flight descriptor, REST query, and MCP tool accepts an immutable, composable **`ArtifactBundleRef`**:

```json
{
  "configs":   { "source": "git://github.com/org/network-configs.git", "ref": "feat/fw-912", "commit": "e4a91c8" },
  "inventory": { "source": "git://github.com/org/netbox-export.git",   "ref": "main",        "commit": "71b02d4" },
  "topology":  { "source": "s3://net-facts/prod/lldp-l1",              "snapshot_id": "2026-12-17T08:00:00Z" },
  "facts":     { "source": "s3://net-facts/prod/arp-bmp-dns",          "snapshot_id": "2026-12-17T08:00:00Z" }
}
```

- **Ergonomic Defaults, Exact Pinning:** Callers may pass just `branch="feat/fw-912"` (or `commit="e4a91c8"`), and the server resolves current branch heads for unspecified companion sources (`inventory`, `topology`, `facts`)—then **returns the exact resolved SHA/timestamp tuple in the response metadata** so any query can be replayed deterministically months later.
- **Zero-Clone Blob Fetching:** Using Git protocol v2 blobless/partial fetches (`--filter=blob:none`), GitHub/GitLab raw-blob APIs, or S3 byte-range GETs, `hier_config_server` reads a commit's directory tree (`git ls-tree`) in milliseconds without checking out untouched device files.

### 7.2 Incremental Commit Indexing (`O(k)` Delta From Parent Commit)

To know *which* files to fetch for an IP address, hostname glob, role, or VRF without parsing all `N` configs on a new commit, the server maintains a lightweight **Commit Routing & Ownership Directory (`CommitIndex`, ~2–4 MiB per 10,000 devices)**:

- Maps `hostname -> (config_blob_sha, platform, site, role)`
- Maps `ip_prefix -> smallvec[(node_id, vrf, iface)]` (interface & VIP ownership directory)
- Maps `node_id -> 1-hop L1/subnet neighbor node_ids`
- Stores per-device `(routing_inputs_hash, policy_inputs_hash)`

When a brand-new commit `C_new` arrives on any branch, the server computes `diff_tree(C_parent, C_new)`:
- If `3` files changed out of `50,000`, it fetches and indexes **only those `3` blobs** (`< 15 ms`), structurally sharing the other `49,997` entries from `CommitIndex(C_parent)`.

### 7.3 Four-Tier Goal-Directed Pull Execution

Rather than materializing a monolithic `NetworkSnapshot`, the query planner inspects the requested `Question` and works backward through four strict cost tiers:

| Cost Tier | Example Questions | Artifacts Pulled on Demand | What Is Skipped | Target Latency (Cold Commit) |
| :--- | :--- | :--- | :--- | ---: |
| **Tier 0: Node-Local Syntax & Policy** | `test_filters`, `filter_line_reachability`, `search_filters`, `compare_filters`, `search_route_policies`, `defined_structures`, `unused_structures`, `nat_rules(nodes=...)` | Only the $k$ matched `config` blobs (hydrated with `ActiveOnly`, or `Full` for structure-hygiene questions) + referenced Panorama/FortiManager template slice | **100%** of other devices, L1/L2/L3 topology, operational facts, and RIB/FIB convergence | **5 – 25 ms** |
| **Tier 1: Neighborhood & Session Compatibility** | `bgp_session_compatibility(nodes=...)`, `ospf_session_compatibility`, `isis_session_compatibility`, `stp_topology(site=...)`, `mlag_properties`, `vrrp_hsrp_properties` | Target $k$ nodes + their **1-hop L1/L2/peering neighbors** from `CommitIndex` + scoped `lldp` / `interface_state` fact records | Unrelated sites/pods, global RIB/FIB fixed-point convergence, and ACL/BDD compilation | **20 – 80 ms** |
| **Tier 2: Scoped Path, Traceroute & Policy Placement** | `traceroute`, `bidirectional_traceroute`, `reachability(src, dst)`, `analyze_firewall_policy_placement` | 1) Resolve `src`/`dst` owners via `CommitIndex` IP map; 2) Pull cached **Domain Border Summaries** (`Adj-RIB-Out` / Lightyear contracts) to bound the **Cone of Influence** ($50\text{–}500$ transit nodes); 3) Hydrate configs, `arp`/`nd`, and `fqdn`/`isdb` facts **only** for CoI nodes | Non-transit leaf/access switches (`95–99%` of fleet configs and ACLs stay cold in Git/S3) | **50 – 250 ms** |
| **Tier 3: Differential Commit Gate & Fleet Sweeps** | `differential_reachability(base_commit, pr_commit)`, `differential_routes`, `detect_loops`, fleet `NetworkAuditSuite` | Walk Merkle `routing_rollup_hash` & `policy_rollup_hash` diff between `base_commit` and `pr_commit`; reuse parent's cached Arrow/packed FIBs if `routing_inputs_hash` is unchanged, or reconverge only dirty routing shards | Re-parsing unchanged configs (`99.9%` cache hit) and reconverging unaffected routing domains | **50 – 400 ms** *(incremental)* |

### 7.4 Content-Addressed Caching Across Branches & Commits

Crucially, internal memoization caches are **never keyed by `(branch, commit_sha)`**—they are keyed by **artifact `BLAKE3` content digests**:

- `NeutralDevice(config_blob_sha, lowering_mode)`
- `CanonicalAclBdd(acl_ir_sha, object_groups_sha)`
- `ConvergedShardRib(shard_topology_sha, shard_routing_inputs_sha, border_rib_in_sha)`

Consequence: when 30 engineers push 30 commits across 30 feature branches, **99.9% of device models, ACL BDDs, and routing shards are already warm in memory/NVMe** before the first query on a new commit even arrives.

### 7.5 Stateless Commit-Addressed API Ergonomics

```bash
# Ask a question directly against any branch/commit without `init_snapshot`:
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

The response includes `resolved_bundle_digests`, `hydrated_devices_count` (e.g., `14 / 48,200`), `cache_hit_ratio`, `epistemic_verdict`, and the `AnswerTable`—giving engineers an "instant Git time-machine" over network behavior.
