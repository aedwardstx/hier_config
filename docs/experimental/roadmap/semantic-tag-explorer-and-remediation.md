# Codec-Driven Semantic Config Tagging, Tagged Remediation & Web UI Tag Explorer

> **Status:** Experimental Roadmap & Implementation Plan (`Wave 1.9`)
> **Scope:** `hier_config_ir`, `hier_config_codecs`, `hier_config_server`, `hier_config_ui`, `hier_config_py`, `hier_config_cli` (`crates/hier_config_core` remains strictly untouched; zero new external runtime dependencies; `#![forbid(unsafe_code)]`; pure in-memory).
> **Companion Synergy:** Composes directly with [Semantic Compliance Workflows](neutral-compliance-workflows.md) (`1.3` tag-confinement proofs) and [Commercial Parity & Enterprise Gaps](forward-parity-and-enterprise-gaps.md#51-automated-dead-config-and-technical-debt-decommissioner) (`1.4` `Safe Prune` dormant-structure highlighting).

---

## 1. Problem Statement & Existing Foundations

`hier_config` v4 already ships both halves of semantic configuration tagging, but they are not yet connected:

1. **Syntactic Multi-Tag Engine (`hier_config_core`):**
   - Every `Node` stores `tags: BTreeSet<String>` (`crates/hier_config_core/src/tree/node.rs`).
   - `Tree` already supports `tags_add`, `tags_remove`, `with_tags`, `all_children_sorted_by_tags(include, exclude)`, and `rendered_text_by_tags(include, exclude)` (preserving minimal parent section headers).
   - `Tree::deep_copy_node_into` preserves node tags during remediation/rollback construction, and `WorkflowRemediation` exposes tag-filtered remediation and rollback rendering (`crates/hier_config_core/src/workflow.rs`).
   - **Gap:** Today, tags only exist if operators hand-author vendor-specific `TagRule` regexes (`snmp-server` on IOS vs. `set system services snmp` on Junos vs. `config system snmp` on FortiOS).
2. **Semantic Codec Lowering (`hier_config_ir` + `hier_config_codecs`):**
   - Every built-in `PlatformCodec` already marks every parsed `NodeId` in `ConsumedNodes` (`crates/hier_config_ir/src/residual.rs`) and projects unconsumed leaves into `ResidualConfig`.
   - **Gap:** `ConsumedNodes` records *that* a node was consumed (`1` bit), not *which semantic domain/feature* consumed it.

**Goal:** Bridge `ConsumedNodes` and `hier_config_core::Tree` via a single-source-of-truth `SemanticTag` enum (`u64` bitmask) so every parsed or emitted line across all 14+ platforms receives a consistent, hierarchical tag vocabulary—unlocking:

1. **Interactive Web UI Tag Explorer:** Process any `hier_config_core` dump or loaded snapshot device, display all lines alongside grouped tag pills, toggle tags (`Include` / `Exclude` / `Off`) with `OR`/`AND` matching, preserve dimmed ancestor context headers, and copy/export filtered config snippets.
2. **Zero-Regex Vendor-Neutral Remediation & Rollback Tagging:** Stamp deterministic domain/feature tags onto `running` and `intended` trees before `WorkflowRemediation`, automatically conveying tags onto added, modified, negated (`no ...`), and rollback lines across every platform.
3. **Closed-Loop Tag Confinement (`1.3`):** Prove via `SemanticCompliancePlan` that filtering remediation by `include_tags = ["management:snmp"]` mutates only `management.snmp` with zero cross-domain leakage.

---

## 2. Testable Goals & Non-Goals

### Testable Goals
1. **Single-Source-of-Truth `SemanticTag` Taxonomy (`<= 64` bits):** A closed, strongly-typed `SemanticTag` enum in `hier_config_ir::tags` where every feature tag (`routing:bgp`, `management:snmp`, `security:acl`, etc.) automatically implies its parent domain bit (`routing`, `management`, `security`) via `const fn bitmask(self) -> u64`. Zero free-form tag strings in codec implementations.
2. **Zero Overhead When Disabled:** `ConsumedNodes::node_tags: Option<Vec<u64>>` is `None` unless `LoweringOptions::retain_semantic_tags == true` (`0` extra heap bytes and `0` measurable latency regression on hot dataplane / `LazySnapshot` paths).
3. **14-Platform Cross-Vendor Sync Oracle:** A CI parity test across all 14 built-in platforms (`CiscoIos`, `AristaEos`, `CiscoNxos`, `CiscoXr`, `JuniperJunos`, `FortinetFortios`, `ArubaAoscx`, `HuaweiVrp`, `HpComware5`, `HpProcurve`, `NokiaSrl`, `RuckusFastiron`, `Vyos`, `Generic`) asserts that equivalent BGP, OSPF, ACL, VLAN, interface, NTP, and SNMP stanzas emit the **identical `SemanticTag` set**, that every consumed leaf carries `>= 1` `SemanticTag`, and that unconsumed leaves receive `residual:affecting` or `residual:benign`.
4. **Zero-Spurious-Diff Tagged Remediation & Rollback:** Stamping deterministic `SemanticTag`s onto `running_tree` and `intended_tree` before `WorkflowRemediation::new(running_tree, intended_tree)` produces the **exact same remediation CLI lines** as untagged remediation (zero spurious diffs from `remediation.rs` tag equality checks), while conveying accurate tags onto added, modified, negated, and rollback lines so `remediation_config_filtered_text(&["management:snmp"], &[])` works identically across all vendors.
5. **Interactive Web UI Tag Explorer:** Both the 3-Pane Provenance Explorer (`?tab=explorer`) and an ad-hoc dump endpoint (`POST /api/v1/tree/tag`) render hierarchical CLI lines with grouped Domain → Feature tri-state pills (`Include` / `Exclude` / `Off`), `OR`/`AND` matching, dimmed ancestor headers, optional UI-only contextual badges (`dormant`, `secret`, `residual:affecting`), and 1-click **"Copy Filtered Config"**.

### Non-Goals
- **Zero edits to `crates/hier_config_core`:** `Tree`, `Node`, `WorkflowRemediation`, and `remediation.rs` remain 100% untouched.
- **Zero new external runtime dependencies** and `#![forbid(unsafe_code)]` preserved across all semantic crates.
- **Pure in-memory processing:** Zero sockets, zero device polling, zero external controller calls.
- **No contextual tags (`dormant`, `shadowed`) stamped pre-diff:** Contextual tags are layered post-diff / in API+UI responses only so `node_a.tags() != node_b.tags()` in `remediation.rs` never emits false remediations on unchanged lines.

---

## 3. Target Architecture & Guardrails

```mermaid
flowchart TD
    RAW["Raw Vendor CLI or HConfig Tree (Running / Intended)"]
    LOWER["PlatformCodec::lower_with_mode (retain_semantic_tags = true)"]
    MASK["ConsumedNodes.node_tags: Vec u64 (Bitmask per NodeId, 0 allocs/line)"]
    STAMP["stamp_semantic_tags(&mut Tree, &ConsumedNodes, &UnknownsLedger)"]
    WF["hier_config_core::WorkflowRemediation (Unmodified Core Engine)"]
    CTX["Post-Diff Contextual Overlay (dormant via StructureGraph, secret via CredentialService)"]
    API["REST / Python / CLI (POST /api/v1/tree/tag, Device Explorer, tag_config, tagged_remediation)"]
    UI["Studio Web UI Tag Explorer (Tri-state Pills, OR/AND, Dimmed Ancestors, Copy Filtered)"]

    RAW --> LOWER
    LOWER --> MASK
    MASK --> STAMP
    STAMP --> WF
    STAMP --> CTX
    WF --> API
    CTX --> API
    API --> UI
```

### 3.1 Canonical `SemanticTag` Enum (`crates/hier_config_ir/src/tags.rs`)
- **Tier 1 — Domains (`bits 0..10`):** `System`, `Interfaces`, `Vrfs`, `Routing`, `Policy`, `Switching`, `Security`, `Overlays`, `Services`, `Management`, `Residual`.
- **Tier 2 — Features (`bits 11..42`):**
  - *Routing:* `RoutingBgp`, `RoutingOspf`, `RoutingIsis`, `RoutingEigrp`, `RoutingRip`, `RoutingStatic`, `RoutingBfd`, `RoutingMulticast`
  - *Policy:* `PolicyPrefixList`, `PolicyCommunityList`, `PolicyAsPathList`, `PolicyRouteMap`, `PolicyPbr`
  - *Switching:* `SwitchingVlan`, `SwitchingStp`, `SwitchingMlag`, `SwitchingLag`
  - *Security:* `SecurityAcl`, `SecurityNat`, `SecurityZonePolicy`, `SecurityNac`, `SecurityMicroseg`
  - *Overlays:* `OverlaysVxlan`, `OverlaysEvpn`, `OverlaysMpls`, `OverlaysSrv6`, `OverlaysTunnel`, `OverlaysIpsec`
  - *Services:* `ServicesQos`, `ServicesLb`, `ServicesDhcp`, `ServicesFhrp`
  - *Management:* `ManagementSnmp`, `ManagementNtp`, `ManagementSyslog`, `ManagementAaa`, `ManagementSsh`, `ManagementTelemetry`
  - *Residual:* `ResidualAffecting`, `ResidualBenign`
- **Canonical strings & parent inheritance:**
  - `tag.as_str()` returns deterministic kebab/colon names (`"routing"`, `"routing:bgp"`, `"management:snmp"`, `"security:acl"`, `"residual:affecting"`).
  - `tag.bitmask() -> u64` sets `(1 << self as u8) | parent_bit`, so marking `RoutingBgp` automatically records both `routing` and `routing:bgp` in one bitwise OR.
- **UI-Only Contextual Tags (`ContextualTag` — strictly post-diff):**
  - `Dormant` (from `StructureGraph::unused_structures` mapped back through `ConsumedNodes::definition_spans`)
  - `Secret` (from `CredentialService::scan_raw_secrets_id` line spans)
  - `Shadowed` (optional, from `FilterLineReachabilityQuestion` when dataplane is available)

### 3.2 Zero-Boilerplate Codec Instrumentation (`ConsumedNodes` Tag Stack)
- Add `node_tags: Option<Vec<u64>>` and an RAII scope guard (`let _t = consumed.enter_tag(SemanticTag::RoutingBgp);`) to `ConsumedNodes` so every existing `consumed.mark(id)` and `consumed.mark_subtree(tree, id)` automatically stamps the active bitmask without changing helper function signatures.
- **Leaf-Only Feature Tagging Rule:** Because `Tree::tags(parent)` unions descendant tags onto parent nodes, codecs stamp container-only tags (`Interfaces`, `Vrfs`) on parent headers and push feature tags (`RoutingOspf`, `SecurityAcl`, `SwitchingVlan`, `ServicesFhrp`) strictly inside child-leaf parser arms. Filtering by `routing:ospf` therefore keeps `interface Ethernet1` as dimmed ancestor context without pulling in unrelated interface children.
- **Stanza-Local Determinism Rule:** Every deterministic `SemanticTag` must depend *only* on the node's own stanza/lineage—never on cross-stanza references—guaranteeing identical tags on unchanged lines in `running` and `intended`.

### 3.3 REST API, Studio Web UI & Python Surface
- **REST (`hier_config_server`):**
  - `POST /api/v1/tree/tag` — pure in-memory `{ platform, config_text, include_contextual_tags? }` returning `{ lines, facets }`.
  - `POST /api/v1/tree/remediate-tagged` — `{ platform, running_text, intended_text, include_tags?, exclude_tags?, match_mode? }` returning tagged remediation & rollback lines + facets.
  - Optional `?include_tags=true` on `GET /api/v1/snapshots/{id}/devices/{device}` for loaded fleet devices.
- **Studio Web UI (`hier_config_ui`):**
  - Tag Filter Bar above the Raw CLI pane in the 3-Pane Explorer (`explorer.rs` + `tag_explorer.ts`) plus an ad-hoc **"Tag & Filter Dump"** drawer.
  - Tri-state pills (`Neutral` → `Include` → `Exclude` → `Neutral`), `OR` / `AND` toggle, grouped Domain → Feature facets with line counts, dimmed ancestor headers, and 1-click **"Copy Filtered Config"**.
  - Client-side bitmask filtering in `< 2 ms` on 10,000-line configs (zero server round-trips on pill clicks).
- **Python (`hier_config.experimental`):**
  - `tag_config(platform, config_text, *, include_contextual=False) -> TaggedConfig`
  - `tagged_remediation(platform, running_text, intended_text) -> TaggedRemediation`

---

## 4. Phased TDD Implementation Plan

```mermaid
flowchart LR
    P1["Phase 1: SemanticTag Enum & ConsumedNodes Tag Stack (hier_config_ir)"]
    P2["Phase 2: Shared Feature Codecs Tagging (management, multicast, firewall, ospf, eigrp, ipv6, qos, mpls, srv6, stp, nac)"]
    P3["Phase 3: 14 Platform Codecs & Cross-Vendor Sync Oracle (platforms/* + tagging.rs)"]
    P4["Phase 4: Tagged Remediation Propagation & Emitter Symmetry (tagging.rs + Compliance Synergy)"]
    P5["Phase 5: REST API + Python PyO3 Facade (hier_config_server + hier_config_py)"]
    P6["Phase 6: Interactive Web UI Tag Explorer (hier_config_ui + TypeScript + ui-check)"]

    P1 --> P2
    P2 --> P3
    P3 --> P4
    P4 --> P5
    P4 --> P6
```

1. **Phase 1 (`hier_config_ir`):** Implement `SemanticTag`, `ContextualTag`, `LoweringOptions::retain_semantic_tags`, and `ConsumedNodes::enter_tag` bitmask recording (`None` when disabled).
2. **Phase 2 (`hier_config_codecs` shared feature helpers):** Add 1-line `enter_tag` scopes across `management_codecs`, `aaa_snmp_codecs`, `multicast_codecs`, `firewall_codecs`, `ospf_vrf_codecs`, `eigrp_rip_codecs`, `ipv6_routing_codecs`, `policy_fwd`, `evpn_topo_codecs`, `mpls_codecs`, `srv6_codecs`, `stp_codecs`, `qos_codecs`, `nac_codecs`, and `vendor_ext_codecs`.
3. **Phase 3 (`hier_config_codecs` 14 platform codecs + `tagging.rs`):** Instrument platform-specific `interfaces`, `bgp`, `vrfs`, `static_routes`, `vlans`, and `system` passes; implement `stamp_semantic_tags` + residual classification; add the **14-Platform Cross-Vendor Sync Oracle** integration test.
4. **Phase 4 (`tagging.rs` remediation & emitter symmetry):** Implement `tagged_remediation`, contextual post-diff overlays (`dormant`, `secret`), and emitter tagging symmetry; lock in the `tagged_remediation == untagged_remediation` zero-spurious-diff property test and `1.3` tag-confinement synergy.
5. **Phase 5 (`hier_config_server` + `hier_config_py`, parallel with Phase 6):** Ship `POST /api/v1/tree/tag`, `POST /api/v1/tree/remediate-tagged`, `?include_tags=true`, and Python `hier_config.experimental.{tag_config, tagged_remediation}` with OpenAPI & `.pyi` stub lockstep.
6. **Phase 6 (`hier_config_ui`, parallel with Phase 5):** Ship the client-side bitmask Tag Filter Bar in the 3-Pane Explorer + ad-hoc paste drawer, Bun tests (`tag_explorer.test.ts`), and `ui-build` / `ui-check`.

---

## 5. Confidence Breakdown by Facet

| Facet | Confidence | Rationale & Key Risk Mitigation |
|---|---:|---|
| **`SemanticTag` enum + `ConsumedNodes` `u64` bitmask stack (Phase 1)** | **97%** | Self-contained in `hier_config_ir`; `Option<Vec<u64>>` guarantees zero overhead when disabled. |
| **Shared feature codec tagging (Phase 2)** | **95%** | All 15 shared feature modules already accept `&mut ConsumedNodes` with clean function boundaries. |
| **REST API & Python `hier_config.experimental` facade (Phase 5)** | **94%** | Thin pure-in-memory wrappers over `tagging.rs` with zero external dependencies. |
| **Interactive Web UI Tag Explorer (Phase 6)** | **93%** | Client-side bitmask filtering runs in `< 2 ms` on 10k-line configs; main UX polish is crisp dimmed ancestor headers on deeply nested configs. |
| **14-Platform cross-vendor parity & leaf-only discipline (Phase 3)** | **87%** | Must ensure platform `interface` parsers stamp feature tags on child leaves rather than container parents so `Tree::tags(parent)` never leaks sibling tags; enforced by the 14-platform sync oracle test. |
| **Tagged remediation & rollback propagation (Phase 4)** | **85%** | `remediation.rs` checks `node_a.tags() != node_b.tags()`; mitigated by strict stanza-local deterministic tags (contextual `dormant`/`secret` tags kept strictly post-diff) and the zero-spurious-diff property test. |
| **Emitter (`render_tree`) tagging symmetry (Phase 4)** | **82%** | Reusing a fast re-lower pass on emitted trees guarantees 100% parser/emitter tag symmetry (~2 ms) vs. instrumenting every `emit_*` helper. |
| **Extended non-`Tree` codecs (PAN-OS XML/set, OpenConfig JSON, ION YAML)** | **75%** *(Post-MVP)* | Deferred beyond Phases 1–6 because extended dialects parse directly into `NeutralConfig` rather than `hier_config_core::Tree`. |

---

## 6. Verification Gates

- `git diff --exit-code crates/hier_config_core`
- `cargo fmt --check && cargo clippy --locked --all-targets --all-features -- -D warnings`
- `cargo test --locked --workspace --all-features`
- `cargo test --locked -p hier_config_codecs --test integration semantic_tagging_parity`
- `cargo test --locked -p hier_config_codecs --test integration tagged_remediation`
- `uv run --no-sync ./scripts/build.py ui-check`
- `uv run --no-sync maturin develop --release --locked && uv run --no-sync ./scripts/build.py check-stubs`
- `uv run --no-sync ./scripts/build.py lint-and-test`
- `uv run --no-sync mkdocs build --strict`
