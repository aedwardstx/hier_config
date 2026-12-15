# Priority 1 Implementation Roadmap (`hier_config.experimental`)

This document is the canonical **Priority 1 (P1)** execution tracker for the initial `hier_config.experimental` v4 foundation. While the broader [Architecture Ideation](index.md) collection and [Master Prioritized Ideation Backlog](prioritized-master-backlog.md) map out all tiers from [Sub-2 GiB Fleet Memory](../architecture/sub-2gb-fleet-memory.md) to million-device sharding and verified intent compilers, this roadmap scopes the **six highest-leverage operational capabilities**—noting which foundational pieces have already landed on the branch and what remains to complete P1.

!!! note "Progress snapshot on current branch"
    Foundational building blocks for several P1 items are already shipped—including `SecretValue` baseline redaction (`P1.1`), `OperationalFactBundle` (`LLDP`, `ARP`/`ND`, `MAC`, `oper_up`) + 14-platform `reversibility_invariants` (`P1.2`), cold SoA `BmpStore` ingestion (`P1.3`), L2 broadcast-domain boundary analysis (`BroadcastDomainBoundary`), and `LoweringMode::ActiveOnly` + `FleetPolicyStore` (see [Sub-2 GiB Fleet Memory](../architecture/sub-2gb-fleet-memory.md) for the Tier-0 push below `2.0 GiB`). The remaining work in P1.1–P1.6 completes keyed `$HC_HMAC$` tokenization, Git bundle CLI/SDK sync, BMP `Loc-RIB` oracle diffing, `find_resiliency_issues()` / timers / `min_bandwidth_bps`, control-plane security/route-leak fault injection, and `simulate_mop_sequence`.

---

## Architectural Guardrails

- **`hier_config_core` stays untouched:** All P1 features live strictly in downstream semantic workspace crates (`hier_config_ir`, `hier_config_codecs`, `hier_config_topology`, `hier_config_batfish_compat`, `hier_config_dataplane`, `hier_config_questions`) and thin PyO3 facades (`hier_config_py` exposed under `hier_config.experimental`).
- **In-memory first, operational-truth grounded:** P1 targets single-site to mid-enterprise snapshots (up to low thousands of devices) in memory, fused with real operational facts (`LLDP`, `ARP`/`MAC`, `BMP`, interface health) so model accuracy is proven against live networks before expanding into distributed storage or autonomous execution.
- **TDD & strict quality gates:** Every P1 deliverable ships with deterministic Rust unit/integration tests, PyO3 facade tests under `hier_config.experimental`, synchronized `.pyi` stubs, and zero unredacted credentials in any fixture.

---

## Priority 1 Overview

| ID | Deliverable | Target Crates | Primary Outcome | Deep-Dive Design |
|---|---|---|---|---|
| **P1.1** | Vendor-Aware Secret Scanner & `$HC_HMAC$` Equality-Preserving Redactor | `hier_config_codecs`, `hier_config_ir`, `hier_config_py` | Safe Git/AI ingestion with intact BGP/OSPF/IPsec/FHRP auth-match checks | [Dev Loop, Secrets, Facts & GitOps](../verification/dev-loop-facts-secrets-and-gitops.md) |
| **P1.2** | Canonical Git Fact Bundle Loader/Exporter & Bidirectional Round-Trip Verifier | `hier_config_topology`, `hier_config_batfish_compat`, `hier_config_questions` | Ground-truth L1/endpoint/health ingestion + empty-diff syntax & dataplane round-trip proof | [Dev Loop, Secrets, Facts & GitOps](../verification/dev-loop-facts-secrets-and-gitops.md) |
| **P1.3** | Operational BMP Feed Ingestion (`Adj-RIB-In` & `Loc-RIB` Oracle Diff) | `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions` | Real upstream ISP/carrier/cloud prefixes + continuous modeled-vs.-live `Loc-RIB` verification | [Trust, Fidelity & Oracles](../verification/fidelity-and-oracles.md) |
| **P1.4** | Automated Resiliency Scanner, Failure-Detection Timers & Capacity-Annotated Reachability | `hier_config_ir`, `hier_config_dataplane`, `hier_config_questions` | Zero-config SPOF/MLAG/static/asymmetric-FW detection, `RecoverySloPolicy`, and `min_bandwidth_bps` | [Resilience & Recovery Timing](../verification/resilience-and-recovery-timing.md) |
| **P1.5** | Control-Plane Security Assertions & Accidental Route-Advertisement Fault Injection | `hier_config_dataplane`, `hier_config_questions` | `max-prefix`, `$HC_HMAC$` auth, bogon/CoPP checks, and one-call route-leak blast-radius simulation | [Identity, Policy & Compliance](../verification/identity-policy-and-security.md) |
| **P1.6** | Multi-Step MOP / Drain Verifier with Live Interface-State Overlay | `hier_config_topology`, `hier_config_questions`, `hier_config_py` | Intermediate-state `[S_0..S_k]` change/drain verification gated by live oper/loss/flap state | [Safe Changes & Agent Gating](../verification/safe-changes-and-agent-gating.md) |

### Execution Dependency Flow

```mermaid
flowchart LR
    P11["P1.1: Secret Scanner &\n$HC_HMAC$ Redactor"] --> P12["P1.2: Git Fact Bundle &\nRound-Trip Verifier"]
    P11 --> P15["P1.5: Control-Plane Security &\nRoute-Leak Fault Injection"]
    P12 --> P13["P1.3: BMP Adj-RIB-In &\nLoc-RIB Oracle Diff"]
    P12 --> P14["P1.4: Resiliency Scanner,\nTimers & min_bandwidth_bps"]
    P12 --> P16["P1.6: Multi-Step MOP / Drain\nVerifier + Live Overlay"]
    P14 --> P16
```

---

## P1.1 — Vendor-Aware Secret Scanner & `$HC_HMAC$` Equality-Preserving Redactor

**Target crates:** `hier_config_codecs`, `hier_config_ir`, `hier_config_py`

### Scope
- **Vendor-aware credential detection:** Combine `hier_config_core` lineage matching with platform-specific secret grammars across all supported codecs to detect cleartext and reversible vendor credentials without over-scrubbing benign descriptions:
  - Local & AAA credentials (`enable secret`, `username ... secret/password`, TACACS/RADIUS keys, Junos `$9$`/`$6$` `encrypted-password`).
  - Routing & FHRP authentication (BGP `neighbor ... password`, OSPF `message-digest-key`/`authentication-key`, IS-IS auth, HSRP/VRRP MD5/key-string, `key chain`).
  - VPN, MACsec & crypto (`crypto isakmp key`, IKEv2 `pre-shared-key`, WireGuard keys, multi-line TLS PEM private keys, FortiOS `ENC`, PAN-OS `<phash>` / API tokens).
  - Management & telemetry (`snmp-server community`, SNMPv3 auth/priv keys, bearer tokens, embedded webhook secrets).
- **Equality-preserving keyed tokenization (`$HC_HMAC$`):** Normalize reversible encodings (e.g., Cisco Type 7, Junos `$9$`) and replace secret payloads with:
  ```text
  $HC_HMAC$<first 16 hex chars of BLAKE3_keyed(fleet_redaction_key, canonical_secret)>
  ```
  Identical secrets map to identical tokens across devices and across backups (eliminating noisy re-salting diffs in Git), while distinct secrets map to distinct tokens—preserving exact peer-compatibility verification for BGP, OSPF, IPsec, and FHRP without exposing plaintext to Git, snapshots, logs, or LLM context windows.
- **Hard pre-commit / ingestion scanner gate:** Stamp redacted outputs with `redaction_policy_version` and provide a strict verification pass that rejects any config or fact bundle containing raw unredacted credentials or PEM private key blocks.
- **Python facade (`hier_config.experimental`):** Expose redaction and scanning helpers via `hier_config_py` with key material passed explicitly by the caller (never hard-coded or logged).

### Acceptance Criteria & Test Strategy
- **Unit corpus across platforms:** Golden tests covering IOS, IOS-XE, IOS-XR, NX-OS, EOS, Junos, FortiOS, and VyOS verifying all four secret categories are redacted while non-secret lines (interface descriptions, BGP route-map names, banner text) remain intact.
- **Determinism & salt-invariance:** Assert that two different Cisco Type 7 encodings of the same cleartext password produce the exact same `$HC_HMAC$` token under a fixed `fleet_redaction_key`, and that changing either the password or the key produces a distinct token.
- **Auth-match preservation:** Integration tests running `bgpSessionCompatibility`, `ospfSessionCompatibility`, `ipsecSessionStatus`, and FHRP auth checks over redacted configs, confirming matched keys pass and mismatched keys fail with identical findings to unredacted inputs.
- **Scanner gate & Python tests:** Negative tests proving raw passwords, SNMP communities, and PEM blocks trigger scanner failure; `hier_config.experimental` unit tests verifying PyO3 bindings and error types.

---

## P1.2 — Canonical Git Fact Bundle Loader/Exporter (`LLDP`, `ARP`/`MAC`, `Interface Health`) + Bidirectional Round-Trip Verifier

**Target crates:** `hier_config_topology`, `hier_config_batfish_compat`, `hier_config_questions`

### Scope
- **Canonical `SnapshotFactBundle` schema & loader/exporter:** Load and emit a deterministic, Git-friendly bundle alongside `configs/` (designed to consume outputs from an existing automated backup pipeline after P1.1 redaction):
  - `.hier-manifest.json` — schema version, `BLAKE3` Merkle root, and `redaction_policy_version` attestation.
  - `inventory/devices.yaml` — hostname, platform, site, role, and optional SRLG tags.
  - `facts/lldp/` (`lldp_neighbors.json`) — ground-truth `Layer1Topology` (`local_node`, `local_iface`, `remote_node`, `remote_iface`), resolving unnumbered/ambiguous links and surfacing cabling drift against config intent.
  - `facts/endpoints/` (`arp_nd_table.json`, `mac_table.json`) — canonical `(ip, mac, vlan, switch, port)` endpoint bindings so reachability queries can target real hosts by IP, MAC, or hostname without hand-authored host stubs.
  - `facts/interface_state.json` — live admin/oper status, negotiated speed, CRC/input error rates, packet loss %, optical Rx/Tx dBm, and recent flap counters (`last_flapped_seconds_ago`, `flap_count_24h`).
- **Noise-free canonical serialization:** Deterministic key sorting and stripping of volatile banner/timestamp lines (`! Last configuration change at ...`) and rapidly ticking counters so `git diff` reflects only meaningful config, topology, or endpoint state changes.
- **Bidirectional round-trip verifier (`verify_bidirectional_roundtrip()`):** Execute `Vendor Config -> NeutralDeviceConfig -> Vendor Config` and assert **both**:
  1. Syntactic idempotence: `WorkflowRemediation` produces an empty remediation diff (`remediation_config` has zero lines).
  2. Semantic equivalence: `differential_reachability` between the original snapshot and the re-rendered snapshot is empty.

### Acceptance Criteria & Test Strategy
- **Bundle round-trip & determinism:** Loading and re-exporting a canonical fact bundle produces byte-identical sorted JSON/YAML and an identical `BLAKE3` manifest digest; volatile timestamp lines are normalized out.
- **L1 & endpoint grounding:** Integration tests proving `lldp_neighbors.json` overrides/resolves L1 adjacency (including cabling-drift findings) and `arp_nd_table.json` + `mac_table.json` enable concrete/symbolic reachability queries by endpoint IP/MAC.
- **Batfish-compat interop:** Verify `hier_config_batfish_compat` can ingest the canonical `Layer1Topology` and host bindings without breaking existing Batfish snapshot loaders.
- **Bidirectional verifier coverage:** Matrix tests running `verify_bidirectional_roundtrip()` across multi-vendor fixtures verifying clean pass on lossless configs and structured failure diagnostics when an intentional syntactic or semantic regression is injected.

---

## P1.3 — Operational BMP Feed Ingestion (`Adj-RIB-In` & `Loc-RIB` Oracle Diff)

**Target crates:** `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions`

### Scope
- **BMP `Adj-RIB-In` ingestion (RFC 7854):** Parse operational BGP Monitoring Protocol checkpoints (OpenBMP / pmacct / GoBMP JSON or MRT-derived exports) into external BGP peer announcements, grounding external ISP, carrier, and cloud prefixes with real AS-paths, communities, MEDs, and next-hops instead of hand-crafted `bgp_announcements.json` mocks.
- **BMP `Loc-RIB` oracle diff (RFC 9069):** Compare the engine's converged modeled `Loc-RIB` per router/VRF against captured live BMP `Loc-RIB` tables and emit a structured `AnswerTable` classifying every discrepancy into one of three actionable buckets:
  1. **Model discrepancy** (route present in both inputs with different best-path selection or rewritten attribute).
  2. **Operational drift** (session down or out-of-band state not reflected in the static config).
  3. **External/provider variance** (prefix missing or altered relative to documented peer policy).
- **Bundle integration:** Support loading `facts/bmp_rib_checkpoints/` directly as part of P1.2's `SnapshotFactBundle`.

### Acceptance Criteria & Test Strategy
- **Parser & schema tests:** Unit tests covering IPv4/IPv6 unicast prefixes, standard/extended/large communities, local-pref, MED, AS-path prepending, and malformed-record handling.
- **External-prefix grounding tests:** End-to-end dataplane tests proving BMP `Adj-RIB-In` feeds drive BGP best-path selection, route-map filtering, and downstream `traceroute()` / `reachability()` results.
- **Oracle diff accuracy:** Controlled tests introducing (a) an intentional route-map mismatch, (b) a down peer in live state, and (c) an unexpected external prefix, verifying exact diff rows and bucket classification with zero false positives on a matching `Loc-RIB`.

---

## P1.4 — Automated Resiliency Scanner, Failure-Detection Timers & Capacity-Annotated Reachability

**Target crates:** `hier_config_ir`, `hier_config_dataplane`, `hier_config_questions`

### Scope
- **Zero-config resiliency scanner (`find_resiliency_issues()`):** Sweep a snapshot automatically and report ranked structural resiliency findings without requiring custom per-site queries:
  - Single points of failure (`min_cut == 1`) between non-access tiers (core, distribution, WAN, firewall).
  - MLAG / vPC orphan ports and missing `peer-gateway` / keepalive separation.
  - Untracked static routes pointing over L2/tunnel/carrier handoffs without BFD or IP SLA `track`.
  - HSRP / VRRP active-gateway vs. STP root misalignment causing L2 tromboning.
  - Post-failure asymmetric stateful firewall return paths detected by running `bidirectional_traceroute` across every single-link and single-node failure.
- **Failure-detection timer extraction & `RecoverySloPolicy`:** Extract configured and platform-default timers into `hier_config_ir` (`BFD min_rx * detect_mult`, OSPF/IS-IS hello/dead intervals, BGP keepalive/hold timers, LACP fast `3s` vs. slow `90s`, HSRP/VRRP timers). Evaluate declarative `RecoverySloPolicy` budgets (`max_detection_ms`, `max_recovery_ms`, `failure_scope`) and pinpoint the exact bottleneck protocol/interface when a flow violates its budget.
- **Capacity-annotated reachability (`min_bandwidth_bps`):** Derive effective link and bundle capacity from `NeutralConfig` plus P1.2 operational facts (physical/negotiated speed, active LACP member count & `min-links`, configured `bandwidth`/shaper/policer ceilings, IPsec/GRE overhead) and extend `reachability()` and `NetworkAuditSuite` to assert both single-path bottleneck capacity and aggregate ECMP/LAG capacity (including under single-link failure).

### Acceptance Criteria & Test Strategy
- **Resiliency anti-pattern suite:** Dedicated positive and negative fixtures for each finding class (SPOF, MLAG orphan, untracked static, FHRP/STP mismatch, post-failure asymmetric stateful firewall) proving exact detection on broken designs and zero findings on remediated designs.
- **Timer extraction & SLO tests:** Cross-vendor unit tests verifying explicit and vendor-default timer extraction (e.g., BFD `300ms x 3 = 900ms` vs. default OSPF dead `40,000ms` vs. default BGP hold `180,000ms`) and `RecoverySloPolicy` pass/fail diagnostics naming the offending link.
- **Bandwidth tests:** Integration tests proving a `10 Gbps -> 100 Mbps` backup failover and a 4x10G LAG degraded to 2x10G fail `min_bandwidth_bps` assertions even when boolean reachability succeeds.

---

## P1.5 — Control-Plane Security Assertions & Accidental Route-Advertisement Fault Injection

**Target crates:** `hier_config_dataplane`, `hier_config_questions`

### Scope
- **Declarative control-plane security assertions (`NetworkAuditSuite`):**
  - **Session hardening:** Assert BGP `maximum-prefix` limits, cryptographic session authentication (`TCP-AO` / `MD5` verified via P1.1 `$HC_HMAC$` equality tokens across BGP, OSPF, IS-IS, and FHRP), and `ttl-security` / scoped `ebgp-multihop` hygiene.
  - **Edge prefix & spoofing guards:** Assert inbound bogon/martian and unexpected `0.0.0.0/0` default-route rejection on external peers, plus explicit inbound/outbound route-maps or prefix-lists on every eBGP session.
  - **Control-plane & management hygiene:** Assert Control Plane Policing (CoPP) presence on routers/switches and management-plane (`SSH`/`NETCONF`/`gNMI`/`SNMP`) binding to management VRFs and source ACLs.
- **One-call accidental route-advertisement fault injection:** Automatically simulate common "fat-finger" routing mistakes on edge, branch, and partner routers and measure blast radius:
  - Accidental `redistribute connected` / `redistribute static` / `network 0.0.0.0/0` without a route-map.
  - Accidental leak of internal RFC 1918 space or `/32` host routes to external eBGP peers.
  - Accidental more-specific `/24` branch advertisement hijacking a data-center `/16` summary.
  - Transit route leak (re-advertising Provider A prefixes to Provider B).
  Assert that aggregation/core inbound prefix-lists, AS-path filters, community scrubbers, and `maximum-prefix` caps quarantine the fault locally.

### Acceptance Criteria & Test Strategy
- **Assertion matrix:** Unit and multi-device tests for each control-plane check (missing `max-prefix`, missing/mismatched `$HC_HMAC$` auth, missing bogon/default filter, missing CoPP) confirming exact `AuditFinding` rows and clean pass on hardened configs.
- **Fault-injection regression tests:** Multi-AS topologies running one-call fault injection against (a) an unguarded hub/edge (must fail with exact leaked-prefix and affected-router witnesses) and (b) a properly filtered hub/edge (must pass with zero routes escaping the quarantine boundary).

---

## P1.6 — Multi-Step MOP / Drain Verifier with Live Interface-State Overlay

**Target crates:** `hier_config_topology`, `hier_config_questions`, `hier_config_py`

### Scope
- **Ordered sequence verifier (`simulate_mop_sequence`):** Evaluate an ordered change or NOS-upgrade sequence `[S_0, S_1, ..., S_k]` alongside its explicit rollback sequence `[R_k, ..., R_1]`, checking `NetworkAuditSuite`, loop freedom, `differential_reachability`, capacity (`min_bandwidth_bps`), and redundancy burn (`min_cut` delta) at **every intermediate state**—not just `S_0` and `S_k`.
- **Vendor graceful-drain & reload modeling:** Model standard maintenance drain primitives (`system-mode maintenance` on EOS/NX-OS, OSPF `max-metric router-lsa`, IS-IS `set-overload-bit`, BGP `graceful-shutdown` community `65535:0` / local-pref drain) and full node removal (cold reload) so a MOP proves 100% clean traffic shift onto surviving peers before rebooting a device.
- **Live interface-state overlay:** Fuse P1.2's `interface_state.json` directly into the baseline `S_0` snapshot before and between steps:
  - Override link availability with live `oper-down` / `err-disabled` status.
  - Mark links exceeding configured packet-loss % or CRC/FCS error thresholds as degraded/unavailable for failover load.
  - Enforce a stability cool-down window (`last_flapped_seconds_ago`, `flap_count_24h`) so draining a primary path fails pre-check if the surviving backup link or BGP session recently flapped.
- **AI-assisted maintenance window gating (`hier_config.experimental`):** Return machine-readable per-step blast-radius tables, redundancy-burn summaries, and model-predicted per-step post-checks (`expected BGP peers`, `expected FIB next-hops`, `expected oper-state`) ready for CI gates and agent/MCP MOP workflows.

### Acceptance Criteria & Test Strategy
- **Intermediate-state hazard detection:** Multi-device migration test where `S_0` and `S_k` both pass all invariants but intermediate step `S_i` introduces a transient forwarding loop or blackhole, verifying `simulate_mop_sequence` rejects the sequence and identifies step `S_i`.
- **Graceful-drain verification:** Dual-spine/dual-edge upgrade test verifying `max-metric` / `graceful-shutdown` drains 100% of transit traffic cleanly onto the surviving peer prior to node reload, and verifies clean symmetry restoration on undrain.
- **Live-overlay safety gates:** Tests injecting live `oper-down`, packet loss (`> 0.1%`), and recent-flap (`< 60 min`) signals onto a backup link, proving the verifier blocks draining the primary link with a clear operational-health finding.
- **Rollback & Python facade tests:** Verify rollback transitions `[R_k..R_1]` restore `S_0` invariants cleanly; test end-to-end Python invocation and typed result objects under `hier_config.experimental`.

---

## Explicit Phase 2+ Deferrals (Out of Scope for P1)

To keep Priority 1 focused, fast to ship, and easy to validate, the following capabilities from the broader ideation architecture are **explicitly deferred** to Phase 2+:

| Deferred Capability | Reason for Deferral | Tracking Document |
|---|---|---|
| **Out-of-Core SQLite / PostgreSQL RAM Offload (`10k–1M` Scale)** | Hot/cold AST offloading, Merkle snapshot DAG storage, and distributed Cone-of-Influence sharding are only needed beyond single-node in-memory scale; P1 validates correctness and workflow value first. | [Scaling to 1,000,000 Devices](../architecture/million-device-scale.md), [Topology Branching & Storage](../architecture/branching-and-storage.md) |
| **Full Multi-Commodity QoS Traffic-Matrix Solver** | P1.4 ships static/active-LAG `min_bandwidth_bps` capacity reachability; full NetFlow/IPFIX demand-matrix ingestion and LLQ/CBWFQ/WRR queue-contention solving under $k$-failure build on top of P1.4 later. | [Resilience & Recovery Timing](../verification/resilience-and-recovery-timing.md) |
| **Full 802.1X / SGT / Hypervisor DFW Micro-Segmentation State Machines** | Modeling IBNS 2.0 switchport NAC state machines, RADIUS `critical-auth` fail-open, TrustSec SGT BDD variables, and NSX/Cilium DFW layers requires dedicated identity-dimension BDD extensions beyond P1. | [Identity, Policy & Compliance](../verification/identity-policy-and-security.md) |
| **Fleet SSH Polling Daemon & DCIM / Inventory UI** | `hier_config` remains a focused verification and remediation engine. Fleet polling is delegated to an existing automated backup pipeline (or a thin lab collector), and inventory is read via pluggable adapters (YAML / NetBox / Nautobot). | [Dev Loop, Secrets, Facts & GitOps](../verification/dev-loop-facts-secrets-and-gitops.md) |
| **Higher-Level `CloudFabric` Abstraction & IaC Compiler** | Multi-cloud neutral modeling (`CloudNetwork`, `TransitRouter`, `TagSecurityPolicy`) and intent-to-Terraform compilation build on top of stable on-prem P1 primitives and `hier_config_cloud` parity. | [Dev Loop, Secrets, Facts & GitOps](../verification/dev-loop-facts-secrets-and-gitops.md), [Compiler, Optimizer & Ecosystem](../architecture/compiler-optimizer-and-ecosystem.md) |

---

## Priority 1 Exit Gate

Priority 1 is complete when all six deliverables (P1.1–P1.6) meet the repository quality gates and end-to-end operational proof:

1. **Zero-secret Git workflow:** A pilot snapshot redacted by P1.1 and bundled by P1.2 passes the pre-push secret scanner, round-trips losslessly through `verify_bidirectional_roundtrip()`, and preserves BGP/OSPF/IPsec/FHRP auth verification.
2. **Live-oracle grounding:** P1.3 ingests live BMP `Adj-RIB-In` feeds and reports modeled-vs.-live `Loc-RIB` oracle parity on the pilot scope.
3. **Automated risk & change gating:** P1.4 (`find_resiliency_issues()`, `RecoverySloPolicy`, `min_bandwidth_bps`), P1.5 (control-plane assertions + route-leak fault injection), and P1.6 (`simulate_mop_sequence` with live interface-state overlay) run end-to-end from both Rust and `hier_config.experimental` in Python.
4. **CI verification:** `cargo fmt --check`, `cargo clippy --locked --all-targets --all-features -- -D warnings`, `cargo test --locked --workspace --all-features`, `cargo llvm-cov` (>= 90% core), `uv run --no-sync ./scripts/build.py lint-and-test` (>= 95% Python), and `uv run --no-sync mkdocs build --strict` all exit 0.
