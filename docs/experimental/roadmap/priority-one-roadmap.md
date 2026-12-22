# Priority 1 Implementation Roadmap (`hier_config.experimental`)

This document tracks the remaining **Priority 1 (P1)** operational deliverables for `hier_config.experimental`. For shipped verification capabilities (`find_resiliency_issues()`, `control_plane_security()`, `simulate_route_leak()`, `policy_path()`, `site_symmetry()`), see [Network Analysis](../network-analysis.md).

---

## Architectural Guardrails

- **`hier_config_core` stays untouched:** All P1 features live strictly in downstream semantic workspace crates (`hier_config_ir`, `hier_config_codecs`, `hier_config_topology`, `hier_config_batfish_compat`, `hier_config_dataplane`, `hier_config_questions`) and thin PyO3 facades (`hier_config_py` exposed under `hier_config.experimental`).
- **In-memory first, operational-truth grounded:** P1 targets single-site to mid-enterprise snapshots (up to low thousands of devices) in memory, fused with real operational facts (`LLDP`, `ARP`/`MAC`, `BMP`, interface health) so model accuracy is proven against live networks before expanding into distributed storage or autonomous execution.
- **TDD & strict quality gates:** Every P1 deliverable ships with deterministic Rust unit/integration tests, PyO3 facade tests under `hier_config.experimental`, synchronized `.pyi` stubs, and zero unredacted credentials in any fixture.

---

## Priority 1 Overview

| ID | Deliverable | Target Crates | Primary Outcome | Deep-Dive Design |
|---|---|---|---|---|
| **P1.1** | Vendor-Aware Secret Scanner & `$HC_HMAC$` Redactor *(Core/REST/MCP/CLI/PyO3 Shipped; Vault Deferred)* | `hier_config_py`, `hier_config_codecs` | Local offline `CredentialService` shipped across Rust, REST, MCP, CLI & `hier_config.experimental` PyO3; optional Vault Transit adapter deferred | [Dev Loop, Secrets, Facts & GitOps](../verification/dev-loop-facts-secrets-and-gitops.md) |
| **P1.2** | Canonical Git Fact Bundle Loader/Exporter & Bidirectional Round-Trip Verifier | `hier_config_topology`, `hier_config_batfish_compat`, `hier_config_questions` | Ground-truth L1/endpoint/health ingestion + empty-diff syntax & dataplane round-trip proof | [Dev Loop, Secrets, Facts & GitOps](../verification/dev-loop-facts-secrets-and-gitops.md) |
| **P1.3** | Operational BMP Feed Ingestion (`Adj-RIB-In` & `Loc-RIB` Oracle Diff) | `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions` | Real upstream ISP/carrier/cloud prefixes + continuous modeled-vs.-live `Loc-RIB` verification | [Trust, Fidelity & Oracles](../verification/fidelity-and-oracles.md) |
| **P1.6** | Multi-Step MOP / Drain Verifier with Live Interface-State Overlay | `hier_config_topology`, `hier_config_questions`, `hier_config_py` | Intermediate-state `[S_0..S_k]` change/drain verification gated by live oper/loss/flap state | [Safe Changes & Agent Gating](../verification/safe-changes-and-agent-gating.md) |

### Execution Dependency Flow

```mermaid
flowchart LR
    P11["P1.1: Secret Scanner &\n$HC_HMAC$ Redactor"] --> P12["P1.2: Git Fact Bundle &\nRound-Trip Verifier"]
    P12 --> P13["P1.3: BMP Adj-RIB-In &\nLoc-RIB Oracle Diff"]
    P12 --> P16["P1.6: Multi-Step MOP / Drain\nVerifier + Live Overlay"]
```

---

## P1.1 — Vendor-Aware Secret Scanner & `$HC_HMAC$` Equality-Preserving Redactor

**Target crates:** `hier_config_codecs`, `hier_config_ir`, `hier_config_py`

!!! success "P1.1 Status — Core Engine, Server REST/MCP, `hcfg` CLI & PyO3 Bindings Shipped"
    - **Shipped:**
      - `crates/hier_config_codecs/src/credentials/`: canonical non-overlapping token grammars (`$HC_HMAC$v<N>:<hex>`, `$HC_ENC$v<N>:<b64url_nonce>:<b64url_ct_tag>`, `$HC_REF$...`, `<REDACTED>`), `is_placeholder()`, `validate_deployable()` hard push guard, and `REDACTION_POLICY_VERSION`.
      - Pure-Rust reversible obfuscation decoders (`decode_cisco_type7`, `decode_junos_type9`) for salt-invariant normalization prior to keyed HMAC.
      - Multi-vendor hybrid lineage + grammar span extractor across all 14 supported platforms (single-line, multi-secret-per-line SNMPv3 auth+priv, and multi-line PEM private key blocks) with zero over-scrubbing on descriptions, banners, and route-maps.
      - Pluggable `SecretCryptoProvider` + pure-Rust `LocalKeyedProvider` (keyed HMAC-SHA256 + ChaCha20/HMAC-SHA256 Encrypt-then-MAC AEAD with versioned `Keyring` rotation), thread-safe non-disclosing `SecretRegistry`, and `CredentialService` (`redact_hmac`, `redact_plain`, `encrypt`, `decrypt`, `scan_raw_secrets`, `validate_deployable`).
      - Server REST endpoints (`POST /api/v1/credentials/{redact,scan,encrypt,decrypt}` with key-gated encrypt/decrypt, read-only enforcement, and zero secret logging) + read-only `scan_credentials` MCP tool in `hier_config_server`.
      - Pure-Rust CLI commands in `crates/hier_config_cli` (`hcfg redact`, `hcfg encrypt`, `hcfg decrypt`, `hcfg scan-secrets`).
      - Local offline PyO3 bindings & Python facade (`crates/hier_config_py/src/credentials.rs`, `hier_config/experimental/credentials.py`) exposing `scan_credentials`, `redact_credentials`, `redact_credentials_plain`, `encrypt_credentials`, `decrypt_credentials`, `validate_deployable`, and `CredentialDeployError` backed by `LocalKeyedProvider` with synchronized `.pyi` stubs and unit tests.
      - Existing foundation: `SecretValue` (`crates/hier_config_ir/src/secret.rs`), `PlatformCodec::redact_secret_line` / `redact_lineage`, `$HC_HMAC$` token awareness in `ControlPlaneSecurityQuestion`, and Studio UI masking (`NeutralInspector.tsx`).
    - **Intentionally Deferred (External Service):** Optional HashiCorp Vault Transit HTTP adapter (`VaultTransitProvider`) behind an opt-in feature flag so default builds remain zero-network and minimal-dependency.

### Deferred Scope (External KMS)
- **Optional external KMS (`VaultTransitProvider`):** Implement `SecretCryptoProvider` backed by HashiCorp Vault Transit HTTP API behind an opt-in feature flag when external-service KMS integration is prioritized.

---

## P1.2 — Canonical Git Fact Bundle Loader/Exporter (`LLDP`, `ARP`/`MAC`, `Interface Health`) + Bidirectional Round-Trip Verifier

**Target crates:** `hier_config_topology`, `hier_config_batfish_compat`, `hier_config_questions`

!!! info "Shipped Foundation vs. Remaining Delta"
    - **Shipped today:** `OperationalFactBundle` (`LLDP`/`CDP` neighbors, `InterfaceOperStatus`, `ArpEntry`, `MacTableEntry`, `EndpointLocation` correlation in `crates/hier_config_topology/src/fact_bundle.rs`), `NetworkSnapshot::apply_fact_bundle`, `LazySnapshot::with_facts`, server sidecar loading, and PyO3 bindings.
    - **Remaining delta:** `.hier-manifest.json` (`BLAKE3` Merkle root + `redaction_policy_version`), extended link-health telemetry fields (`crc_error_rate`, `packet_loss_pct`, `rx_dbm`/`tx_dbm`, `last_flapped_seconds_ago`, `flap_count_24h`), volatile-banner Git normalizer, and the single-call `verify_bidirectional_roundtrip()` gate.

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

!!! info "Shipped Foundation vs. Remaining Delta"
    - **Shipped today:** `BmpFeedIngestor` (`RouteArena`-backed `12 B/record` in-memory `SoA` `Adj-RIB-In` pages + hot multipath `Loc-RIB`) and 3-bucket `BmpOracleDiff::compare` in `crates/hier_config_dataplane/src/bmp_store.rs`.
    - **Remaining delta:** OpenBMP / GoBMP / pmacct JSON & MRT parsers wired into `SnapshotFactBundle` (`facts/bmp_rib_checkpoints/`), external BGP peer grounding during snapshot convergence, and exposing `bmp_oracle_diff` as a first-class Question in `hier_config_questions`, Studio UI, REST, and MCP.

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
| **Out-of-Core SQLite / PostgreSQL RAM Offload (`10k–1M` Scale)** | Hot/cold AST offloading, Merkle snapshot DAG storage, and distributed Cone-of-Influence sharding are only needed beyond single-node in-memory scale; P1 validates correctness and workflow value first. | [Scaling to 1,000,000 Devices](million-device-scale.md), [Topology Branching & Storage](branching-and-storage.md) |
| **Full Multi-Commodity QoS Traffic-Matrix Solver** | P1.4 ships static/active-LAG `min_bandwidth_bps` capacity reachability; full NetFlow/IPFIX demand-matrix ingestion and LLQ/CBWFQ/WRR queue-contention solving under $k$-failure build on top of P1.4 later. | [Resilience & Recovery Timing](../verification/resilience-and-recovery-timing.md) |
| **Full 802.1X / SGT / Hypervisor DFW Micro-Segmentation State Machines** | Modeling IBNS 2.0 switchport NAC state machines, RADIUS `critical-auth` fail-open, TrustSec SGT BDD variables, and NSX/Cilium DFW layers requires dedicated identity-dimension BDD extensions beyond P1. | [Identity, Policy & Compliance](../verification/identity-policy-and-security.md) |
| **Fleet SSH Polling Daemon & DCIM / Inventory UI** | `hier_config` remains a focused verification and remediation engine. Fleet polling is delegated to an existing automated backup pipeline (or a thin lab collector), and inventory is read via pluggable adapters (YAML / NetBox / Nautobot). | [Dev Loop, Secrets, Facts & GitOps](../verification/dev-loop-facts-secrets-and-gitops.md) |
| **Higher-Level `CloudFabric` Abstraction & IaC Compiler** | Multi-cloud neutral modeling (`CloudNetwork`, `TransitRouter`, `TagSecurityPolicy`) and intent-to-Terraform compilation build on top of stable on-prem P1 primitives and `hier_config_cloud` parity. | [Dev Loop, Secrets, Facts & GitOps](../verification/dev-loop-facts-secrets-and-gitops.md), [Compiler, Optimizer & Ecosystem](compiler-optimizer-and-ecosystem.md) |

---

## Priority 1 Exit Gate

Priority 1 is complete when the remaining deliverables (`P1.1`, `P1.2`, `P1.3`, `P1.6`) meet the repository quality gates and end-to-end operational proof:

1. **Zero-secret Git workflow:** A pilot snapshot redacted by P1.1 and bundled by P1.2 passes the pre-push secret scanner, round-trips losslessly through `verify_bidirectional_roundtrip()`, and preserves BGP/OSPF/IPsec/FHRP auth verification.
2. **Live-oracle grounding:** P1.3 ingests live BMP `Adj-RIB-In` feeds and reports modeled-vs.-live `Loc-RIB` oracle parity on the pilot scope.
3. **Multi-step change gating:** P1.6 (`simulate_mop_sequence` with live interface-state overlay) runs end-to-end from both Rust and `hier_config.experimental` in Python.
4. **CI verification:** `cargo fmt --check`, `cargo clippy --locked --all-targets --all-features -- -D warnings`, `cargo test --locked --workspace --all-features`, `cargo llvm-cov` (>= 90% core), `uv run --no-sync ./scripts/build.py lint-and-test` (>= 95% Python), and `uv run --no-sync mkdocs build --strict` all exit 0.
