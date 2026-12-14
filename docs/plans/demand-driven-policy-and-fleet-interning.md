# Demand-Driven Policy Lowering, Dormant Hydration & Fleet Object Interning — Planning Doc

> Drafted from the repository planning conventions in `docs/plans/ipv6-and-hundred-million-scale.md` and `create-plan`.

## Status

- **State:** Proposed
- **Owner:** hier_config maintainers
- **Last updated:** 2026-12-14
- **Workflow:** interactive
- **Jira:** skipped (open-source GitHub repository)
- **Related:** Branch `feat/vendor-neutral-topology` ([PR](https://github.com/aedwardstx/hier_config/pull/new/feat/vendor-neutral-topology)), [ipv6-and-hundred-million-scale.md](ipv6-and-hundred-million-scale.md), [million-device-scale.md](../ideation/million-device-scale.md), `crates/hier_config_batfish_compat/BENCHMARKS.md`

On ship, route durable architecture details to `docs/dev/architecture.md` and `docs/user/vendor-neutral-configs.md`, register any new user/developer pages in `mkdocs.yml`, and archive this plan to `docs/plans/archived/`.

## Problem Statement

After parallel batch ingestion, cached `Arc<SynthesizedTopology>`, dirty-set control-plane convergence, and `CompactEvpnTables` landed (`d962fb4` / `920bc6eb`), a 4,651-device multi-vendor fleet (`63.6M` configuration lines, including `1,009` FortiOS `show full-configuration` firewalls) loads and converges end-to-end in `18.70 s` with **`3.64 GiB` peak RSS** (`2.46 GiB` immediately after ingestion). Two policy and object-memory problems remain inside that `2.46 GiB` ingestion footprint:

1. **Orphaned and administratively disabled policy/object definitions are eagerly lowered into `NeutralConfig` RAM:**
   Empirical inspection of a 10-firewall FortiOS sample (`80,686` `firewall address`, `5,578` `firewall addrgrp`, `4,914` `firewall service custom`, `31,790` `firewall policy` blocks) shows that **`10.2%` of address objects, `6.0%` of address groups, `33.6%` of custom services, and `4.5%` of firewall policies (`set status disable`)** are never referenced by any enabled policy. Similar unapplied `ip access-list`, `object-group`, `prefix-list`, and `route-map` stanzas appear across Cisco IOS, NX-OS, IOS-XR, Arista EOS, and HP ProCurve configs. Naively dropping orphans during lowering would break lossless same-vendor round-tripping (`to_hconfig()` / `remediation()` emitting unintended `delete` / `no` commands), break hygiene questions (`unused_structures()`, `defined_structures()`), and break candidate-policy verification (`test_filters()`, `search_route_policies()`, `snap.fork()`).
2. **Actively referenced firewall objects and zone policies are duplicated `O(devices)` across centrally templated fleets:**
   Even after excluding orphans, **`~90%` of FortiOS address/service objects and `~95.5%` of firewall policies ARE actively referenced**—totaling **`~7.2M` referenced address objects and `~3.0M` enabled firewall rules** across `1,009` firewalls. While `SnapshotAclCache` (`AclStore`) already deduplicates `CanonicalIpv4Acl` / `CanonicalIpv6Acl` via `Arc`, `NeutralConfig.network_object_groups`, `service_object_groups`, and `zone_policies` (`crates/hier_config_ir/src/schema.rs`) remain unshared per-device `BTreeMap` / `Vec` allocations, duplicating identical enterprise/branch firewall templates thousands of times in RAM.

All changes must preserve `#![forbid(unsafe_code)]` across pure-Rust analysis crates, zero edits to `crates/hier_config_core`, lossless same-vendor `RenderMode::Strict` round-trips, and deterministic query outputs.

## Visual Overview

```mermaid
flowchart LR
    Raw["Vendor Tree / File\n(DeviceSource)"] --> Lower["Lowering Pipeline\n(ActiveOnly vs Full)"]
    Lower -->|"Reachable from active roots"| Model["NeutralConfig\n(Active IR + FleetObjectStore Arcs)"]
    Lower -->|"Unapplied / disabled\n(NodeIds unmarked)"| Res["ResidualConfig\n(+ dormant_roots bitmap)"]
    Lower -->|"Names & kinds (~32 B)"| Cat["dormant_structures\nBTreeSet<StructureId>"]

    Res -->|"retain_residual=True"| Lossless["Lossless Same-Vendor\nrender_tree / remediation"]
    Res -->|"dormant_roots skipped"| Ledger["UnknownsLedger &\nParseWarning (No False Positives)"]
    Cat --> Hygiene["unused_structures() &\ndefined_structures() (<1 ms)"]

    Res -.->|"hydrate_structures()\non fork() or testFilters"| Model
    Raw -.->|"Cold hydration when\nretain_residual=False"| Model
```

## Critical Evaluation & Enhancements Over Initial Concept

Evaluating the initial concept (*"start at attachment points during lowering so unapplied policy falls into `ResidualConfig`; read `unused_structures` from `ResidualConfig`; lazily promote on `fork()`"*) surfaced six critical architectural refinements built into this plan:

1. **Single Canonical IR Reachability Closure Instead of 14 Divergent Two-Pass Codecs:**
   Rewriting all 14 vendor codecs (`12,000+` LOC) to perform independent attachment-first graph walks would duplicate transitive reference rules (`BGP peer-group -> neighbor -> route-map -> prefix-list / community-list / as-path-list`; `VRF leak -> route-policy / rib-group`; `interface -> ACL -> nested object-group`; `enabled zone policy -> addrgrp -> address / service`; `NAC port -> user-role -> ACL`) 14 times. Missing a single reference edge in any codec would silently push an **active** policy into `ResidualConfig`—a soundness bug. Instead:
   - Define **one canonical `compute_active_structure_closure(&NeutralConfig)`** in `hier_config_ir` paired with `DefinitionProvenance` (`StructureId -> SmallVec<[NodeId; 2]>`) on `ConsumedNodes` so unreachable definitions have their `NodeId` subtrees unmarked universally across all 14 codecs before `ResidualConfig::from_unconsumed` runs.
   - Add targeted **fast pre-scan skipping** only on high-cardinality sections (`fortinet_fortios.rs` `firewall address` / `addrgrp` / `service custom` / `set status disable` policies, plus IOS/NX-OS/EOS `object-group` / `ip access-list`) so millions of unreferenced nodes are never transiently allocated during `load_files_parallel`.
2. **Prevent False-Positive `UnknownsLedger` and `ParseWarning` Downgrades (`dormant_roots`):**
   Both `UnknownsLedger` (`crates/hier_config_questions/src/unknowns.rs`) and `collect_device_warnings` (`crates/hier_config_questions/src/introspection_questions.rs`) inspect `ResidualConfig`. Without tagging intentionally unlowered definitions, an orphaned `ip access-list` or disabled `config firewall policy` in `ResidualConfig` would be misclassified as `ResidualImpact::Affecting` (falsely downgrading `Proven` -> `Conditional`) and emit spurious `"unmodeled_residual_line"` parse warnings. Tracking `dormant_roots` on `ResidualConfig` eliminates both false positives cleanly.
3. **Name-Only `dormant_structures` Manifest + Expanded `StructureKind`:**
   `StructureKind` currently covers only 7 router types (`Ipv4Acl`, `Ipv6Acl`, `PrefixList`, `RoutePolicy`, `Vrf`, `Vlan`, `Interface`)—omitting `NetworkObjectGroup`, `ServiceObjectGroup`, `CommunityList`, `AsPathAccessList`, `NatPool`, `PbrPolicy`, `FirewallPolicy`, and `NacUserRole`. Expanding `StructureKind` and storing a compact `dormant_structures: BTreeSet<StructureId>` (`~32 B` per orphan) on `NeutralConfig` lets `unused_structures()` and `defined_structures()` execute in `< 1 ms` from RAM **even when `retain_residual=False`** (no residual scan or disk read needed for structure inventories).
4. **Keep `shutdown` Interface Bindings in the Root Set; Prune True Orphans & Disabled Rules:**
   Policies explicitly bound to administratively `shutdown` interfaces account for `< 0.5%` of RAM, whereas keeping them in the active root set guarantees `no shutdown` and link-failover what-if simulations on `snap.fork()` remain $O(1)$ without re-parsing. True orphans (zero references anywhere) and administratively disabled firewall rules (`set status disable`, plus objects referenced *exclusively* by disabled rules) are classified as dormant.
5. **Auto-Hydration for Targeted Candidate-Policy Questions (`testFilters`, Minesweeper), Not Just `fork()`:**
   Engineers routinely run `test_filters(filters="CANDIDATE_ACL")`, `filter_line_reachability(filters="CANDIDATE_ACL")`, and `search_route_policies(policies="CANDIDATE_RMAP")` against staged policies *before* attaching them to an interface or BGP peer. `hydrate_structures()` will automatically promote matching `dormant_structures` from `ResidualConfig` (when in memory) or a lightweight `DeviceSource` path handle (recorded by `load_files_parallel` when `retain_residual=False`).
6. **Combine Root-Set Lowering with Content-Addressed `FleetObjectStore` (`Arc` Sharing):**
   Because `~90%` of FortiOS objects/policies are actively referenced and templated across `1,009` firewalls, pairing `LoweringMode::ActiveOnly` with snapshot-level BLAKE3 content-addressed `Arc` interning for `NetworkObjectGroup`, `ServiceObjectGroup`, and `ZonePolicyRule` slices delivers a `~2.5–3.5x` reduction in post-ingest fleet RSS (`2.46 GiB -> ~0.75–0.95 GiB`) instead of the `~10–15%` reduction from orphan pruning alone.

## Goals & Non-Goals

- **Goals:**
  - **Lossless attachment-driven lowering (`LoweringMode::ActiveOnly`):** Unreferenced policy/object definitions and `set status disable` firewall rules remain unmarked in `ConsumedNodes` (falling naturally into `ResidualConfig` when `retain_residual=True` and occupying zero AST RAM when `retain_residual=False`), preserving `0`-diff same-vendor `render_tree(RenderMode::Strict)` and `remediation()`.
  - **Zero false-positive epistemic downgrades:** `UnknownsLedger`, `ParseWarningQuestion`, and `ViConversionWarningQuestion` ignore `dormant_roots` by default (`Proven` devices with unused ACLs remain `Proven`).
  - **Exact `< 1 ms` structure hygiene in all retention modes:** `unused_structures()` and `defined_structures()` return identical results under `ActiveOnly` and `Full` across all router and firewall `StructureKind`s, even when `retain_residual=False`.
  - **Transparent `< 5 ms` lazy promotion (`hydrate_structures`):** Binding a dormant structure on a `snap.fork()` branch or querying it by name in `test_filters` / `filter_line_reachability` / `compare_filters` / `search_route_policies` / `compare_route_policies` promotes that structure (and its transitive dependencies) on demand from `ResidualConfig` or `DeviceSource`.
  - **Fleet-wide object & zone-policy deduplication (`FleetObjectStore`):** Content-address and share `Arc<NetworkObjectGroup>`, `Arc<ServiceObjectGroup>`, and `Arc<[ZonePolicyRule]>` across devices in `NetworkSnapshot`, reducing 4,651-device post-ingest RSS from `2.46 GiB` to **`<= 1.0 GiB`** while keeping `NeutralDeviceConfig` self-contained and `O(1)` copy-on-write forkable.
- **Non-Goals:**
  - Editing `crates/hier_config_core/`.
  - Introducing external database dependencies or `unsafe` code.
  - Changing the wire JSON format of `NeutralConfig` for existing fields (`Arc<T>` serializes/deserializes transparently via `serde` `rc` feature already workspace-compatible or custom transparent wrapper).

## Options Considered

### Option A — Provenance-Tracked `ActiveOnly` Lowering + Fast Heavy-Section Pre-Scan + `DormantStructureCatalog` + `FleetObjectStore` (Recommended)

- **Sketch:**
  1. Add `LoweringMode::{Full, ActiveOnly}` and `DefinitionProvenance` on `ConsumedNodes`, backed by one canonical `compute_active_structure_closure(&NeutralConfig)` in `hier_config_ir`, plus fast pre-scan skipping in `fortinet_fortios.rs` and IOS/NX-OS/EOS object/ACL codecs.
  2. Tag dormant subtrees in `ResidualConfig::dormant_roots` and record `(StructureKind, name)` in `NeutralConfig::dormant_structures`.
  3. Provide `hydrate_structures()` backed by `ResidualConfig::tree` or `DeviceSource` (`load_files_parallel` path handle).
  4. Intern `Arc<NetworkObjectGroup>`, `Arc<ServiceObjectGroup>`, and `Arc<[ZonePolicyRule]>` in a lock-sharded `FleetObjectStore` on `NetworkSnapshot` insertion and surface deduplication metrics in `memory_stats()`.
- **Pros/cons:** Single audited reference-closure source of truth across all 14 platforms; preserves 100% lossless `ResidualConfig` round-tripping; avoids transient allocation on `8M+` FortiOS objects; cuts fleet IR RAM by `~2.5–3.5x`; keeps `unused_structures()`, `UnknownsLedger`, `testFilters`, and `snap.fork()` seamless. Slight added complexity in maintaining `DefinitionProvenance` spans on codecs.
- **Cost/risk:** Medium effort across 5 bounded phases; low soundness risk because `ActiveOnly` vs `Full` reachability equivalence is property-testable on every platform.

### Option B — Rewrite All 14 Platform Codecs Into Bespoke Two-Pass Top-Down Attachment Walkers Without Fleet Interning

- **Sketch:** Refactor every codec in `crates/hier_config_codecs/src/platforms/*.rs` to index raw `NodeId` headers first, parse interfaces/routing/policies, and recursively jump back into `Tree` for referenced definitions; leave `NetworkObjectGroup` and `ZonePolicyRule` unshared per device.
- **Pros/cons:** Avoids temporary lowering of unused definitions on minor platforms (`VyOS`, `Comware`, `Huawei`), but duplicates complex transitive reference logic across 14 codecs (high risk of silently dropping an active policy on one vendor) and misses the `85–90%` referenced-object duplication across `1,009` FortiOS firewalls (saving only `~250 MiB` instead of `~1.5 GiB`).
- **Cost/risk:** High maintenance and soundness risk; low memory ROI on templated firewall fleets.

### Option C — Do Nothing

- **Sketch:** Continue lowering all defined policies/objects eagerly into per-device `BTreeMap`/`Vec` fields on `NeutralConfig`.
- **Pros/cons:** Zero implementation work; wastes `~1.5+ GiB` RAM across 1,000+ templated firewalls and compiles/retains dead disabled rules and orphaned object books.
- **Cost/risk:** Blocks scaling multi-branch firewall verification to 10,000+ appliances on commodity memory budgets.

### Recommendation

Adopt **Option A**. It honors every property of attachment-driven lowering (unapplied definitions stay in `ResidualConfig` losslessly and cost zero AST RAM when `retain_residual=False`), eliminates the soundness hazard of 14 hand-rolled reference walkers, prevents `UnknownsLedger` false positives, preserves `< 1 ms` hygiene queries and `< 5 ms` branch hydration, and pairs orphan elimination with `FleetObjectStore` `Arc` deduplication for maximum RAM reduction on Fortinet fleets.

## Phased Implementation Plan

### Milestone A — Canonical Reference Closure, Provenance & Dormant Metadata

- **Exit check:** `cargo test --locked --package hier_config_ir --package hier_config_codecs`

#### Phase 1 — Expanded `StructureKind`, `DefinitionProvenance`, and Canonical `compute_active_structure_closure` (M)

- **Scope:** Extend `hier_config_ir` with complete firewall/router `StructureKind` coverage, `LoweringMode::{Full, ActiveOnly}`, provenance span tracking on `ConsumedNodes`, `dormant_structures` on `NeutralConfig`, and `dormant_roots` on `ResidualConfig`.
- **Target files:** `crates/hier_config_ir/src/{schema.rs,residual.rs,codec.rs,lib.rs}`
- **Actions:**
  1. Add `NetworkObjectGroup`, `ServiceObjectGroup`, `CommunityList`, `AsPathAccessList`, `NatPool`, `PbrPolicy`, `SecurityZone`, `FirewallPolicy`, `LbPool`, `VirtualServer`, and `NacUserRole` variants to `StructureKind`.
  2. Add `DefinitionProvenance` recording `(StructureId, SmallVec<[NodeId; 2]>)` on `ConsumedNodes` and `dormant_roots: BTreeSet<u32>` on `ResidualConfig`.
  3. Implement `compute_active_structure_closure(&NeutralConfig) -> BTreeSet<StructureId>` traversing all active roots (interfaces, static routes/tracks, OSPF/OSPFv3/IS-IS/EIGRP/RIP/BGP processes & peer-groups, VRF leaks/rib-groups, NAT/PBR, VIPs, NAC switchports, and enabled `zone_policies`) to fixed point with cycle detection.
  4. In `lower_tree_with_codec_opts`, when `LoweringMode::ActiveOnly` is selected, unmark unreachable `DefinitionProvenance` subtrees in `ConsumedNodes`, record theirroot IDs in `ResidualConfig::dormant_roots`, move their `StructureId`s into `model.dormant_structures`, and prune their structs from `model` before `shrink_to_fit()`.
- **Acceptance criteria:** Unit tests verify that for a config with both attached and orphaned ACLs, nested object-groups, route-maps, and disabled firewall rules: (a) `ActiveOnly` retains only reachable structures in `model`, (b) orphaned subtrees appear verbatim in `residual.tree` and `dormant_roots`, (c) `render_tree(Strict)` produces byte-identical output to `Full`, and (d) `Dataplane` RIB/FIB/reachability outputs are 100% identical between `ActiveOnly` and `Full`.
- **Risks & mitigations:** Cycle in nested `addrgrp` / `object-group` or `route-policy` chains -> use a `visited: BTreeSet<StructureId>` worklist so cyclic groups terminate in $O(V + E)$.

#### Phase 2 — Fast Pre-Scan Skipping in FortiOS & Cisco/EOS Codecs + Provenance Wiring Across All 14 Codecs (M)

- **Scope:** Avoid even transient AST construction for unreferenced FortiOS `firewall address` / `addrgrp` / `service custom` / `set status disable` policies and large IOS/NX-OS/EOS object-groups/ACLs during `ActiveOnly` lowering, and wire `DefinitionProvenance` across all 14 platform codecs.
- **Target files:** `crates/hier_config_codecs/src/platforms/{fortinet_fortios.rs,cisco_ios.rs,cisco_nxos.rs,cisco_xr.rs,arista_eos.rs,aruba_aoscx.rs,hp_procurve.rs,juniper_junos.rs,vyos.rs,baseline.rs}`, `crates/hier_config_codecs/src/policy_fwd.rs`
- **Actions:**
  1. In `fortinet_fortios.rs` under `LoweringMode::ActiveOnly`: scan `config firewall policy` first, skipping entries with `set status disable` (recording them in `dormant_roots` + `dormant_structures`); compute the transitive closure of referenced `addrgrp` / `address` / `service` / `vip` / `ippool` names from enabled policies + NAT + routing, and skip lowering unreferenced `edit` blocks in `config firewall address`, `addrgrp`, and `service custom` directly (recording them in `dormant_roots` + `dormant_structures` with zero struct allocation).
  2. Wire `consumed.record_definition(StructureId, node_id)` across all remaining codecs so universal `ActiveOnly` unmarking works across all 14 platforms.
- **Acceptance criteria:** Lowering a FortiOS config with `5,000` unreferenced `firewall address` objects and `500` `set status disable` policies in `ActiveOnly` mode allocates zero `NetworkObjectGroup` / `ZonePolicyRule` entries for them, preserves 100% lossless `render_tree(Strict)` output, and passes all 14-platform `reversibility_invariants` tests.
- **Risks & mitigations:** FortiOS `addrgrp` referencing nested `addrgrp`s -> build a lightweight `name -> member names` slice index over `config firewall addrgrp` before filtering `config firewall address`.

### Milestone B — Epistemic Ledger Accuracy, Hygiene Questions & Lazy Hydration

- **Exit check:** `cargo test --locked --package hier_config_topology --package hier_config_questions`

#### Phase 3 — `UnknownsLedger` Dormant Filtering, `< 1 ms` Hygiene Questions & On-Demand `hydrate_structures` (M)

- **Scope:** Teach `UnknownsLedger` and `ParseWarningQuestion` to ignore `dormant_roots`, wire `unused_structures()` and `defined_structures()` to `dormant_structures`, and implement transparent on-demand structure hydration for `snap.fork()` and targeted filter/route-policy questions.
- **Target files:** `crates/hier_config_questions/src/{unknowns.rs,questions.rs,introspection_questions.rs}`, `crates/hier_config_topology/src/snapshot.rs`
- **Actions:**
  1. In `unknowns.rs` and `introspection_questions.rs` (`collect_device_warnings`), skip residual subtrees rooted in `ResidualConfig::dormant_roots` by default (adding `.with_include_dormant(true)` on `UnknownsLedgerQuestion` for full audit visibility).
  2. Update `UnusedStructuresQuestion` and `DefinedStructuresQuestion` to include `model.dormant_structures` so `ActiveOnly` (`retain_residual=True` or `False`) produces exact structure inventories in `< 1 ms`.
  3. Record optional `DeviceSource { platform: Platform, file_path: Box<str> }` on `NetworkSnapshot` during `load_files_parallel`, and implement `NetworkSnapshot::hydrate_device_structures(device, targets)` (resolving first from `residual.tree`, falling back to `DeviceSource` when `retain_residual=False`).
  4. Auto-invoke `hydrate_device_structures` when `test_filters`, `filter_line_reachability`, `compare_filters`, `search_route_policies`, or `compare_route_policies` queries a structure present in `dormant_structures`, and provide `NeutralConfig::bind_and_hydrate` for `fork()` edits.
- **Acceptance criteria:** (a) A clean device plus an orphaned ACL retains `EpistemicVerdict::Proven` under `ActiveOnly`; (b) `unused_structures()` and `defined_structures()` return identical rows under `Full` and `ActiveOnly` (`retain_residual=False`); (c) `test_filters(filters="ORPHAN_ACL")` and `fork()` binding `"ORPHAN_ACL"` auto-hydrate and evaluate it accurately in both retention modes.
- **Risks & mitigations:** Deleted/moved backing file when `retain_residual=False` -> surface a typed `QuestionError::DormantSourceUnavailable` naming the device and structure rather than silently returning empty results.

### Milestone C — Fleet-Wide Content-Addressed Policy & Object Deduplication

- **Exit check:** `cargo test --locked --workspace && uv run --no-sync ./scripts/build.py lint-and-test`

#### Phase 4 — `FleetObjectStore` Content-Addressed `Arc` Sharing for Firewall Objects & Zone Policies (M)

- **Scope:** Eliminate `O(devices)` RAM duplication of identical `NetworkObjectGroup`, `ServiceObjectGroup`, and `ZonePolicyRule` tables across centrally managed firewall/router fleets.
- **Target files:** `crates/hier_config_ir/src/{policy_fwd.rs,firewall.rs,schema.rs}`, `crates/hier_config_topology/src/{acl_intern.rs,snapshot.rs}`, `crates/hier_config_dataplane/src/{nat_pbr.rs,firewall.rs}`
- **Actions:**
  1. Store `Arc<NetworkObjectGroup>` and `Arc<ServiceObjectGroup>` values in `NeutralConfig::{network_object_groups, service_object_groups}` and `Arc<[ZonePolicyRule]>` (or shared `Arc<ZonePolicyRule>`) for `zone_policies`, preserving transparent `serde` serialization and `Arc::make_mut` copy-on-write mutation semantics.
  2. Extend `SnapshotAclCache` into a sharded BLAKE3 content-addressed `FleetPolicyStore` invoked automatically during `NetworkSnapshot::insert_devices` / `add_device` so identical object groups, service groups, ACLs, and zone-policy rule lists across `1,000+` firewalls share a single heap allocation.
  3. Expose `unique_object_groups`, `total_object_group_bindings`, `unique_zone_policy_sets`, and `interned_policy_bytes` in `NetworkSnapshot.memory_stats()`.
- **Acceptance criteria:** Loading `1,000` devices each carrying `5,000` templated `NetworkObjectGroup`s and `1,000` `ZonePolicyRule`s (`5M` objects + `1M` rules) consumes `< 120 MiB` RSS with `Arc::strong_count == 1000` per shared template, and mutating one device on a `snap.fork()` branch leaves all other `999` devices untouched.
- **Risks & mitigations:** Downstream pattern matching on `NeutralConfig` fields -> `Arc<T>` implements `Deref<Target = T>`, so read-only callers in `hier_config_dataplane` and `hier_config_questions` require minimal or zero deref adjustments; mutations use `Arc::make_mut`.

#### Phase 5 — PyO3 Wiring, Stubs, Fleet Verification & Benchmark Update (S)

- **Scope:** Expose `active_only: bool` on Python loaders, regenerate `.pyi` stubs, validate on the 4,651-device snapshot fleet and synthetic benchmarks, and update documentation.
- **Target files:** `crates/hier_config_py/src/{neutral.rs,topology.rs}`, `hier_config/_hier_config_rust.pyi`, `crates/hier_config_batfish_compat/BENCHMARKS.md`, `CHANGELOG.md`
- **Actions:**
  1. Add `active_only: bool = True` keyword parameter on `NetworkSnapshot.load_files_parallel` / `load_devices_parallel` (and `active_only: bool = False` on standalone `NeutralConfig.from_hconfig` unless flipped per Open Question #1), regenerate `hier_config/_hier_config_rust.pyi` via `uv run --no-sync ./scripts/build.py generate-stubs`, and rebuild the release wheel.
  2. Re-profile the 4,651-device multi-vendor fleet and synthetic firewall scale benchmark under `/usr/bin/time -l`, updating `BENCHMARKS.md` and `CHANGELOG.md`.
- **Acceptance criteria:** `cargo fmt --check`, `cargo clippy --locked --workspace --lib -- -D warnings`, `cargo test --locked --workspace`, `uv run --no-sync ./scripts/build.py lint-and-test`, and `uv run --no-sync mkdocs build --strict` all exit `0`, and 4,651-device post-ingest RSS drops from `2.46 GiB` to `<= 1.0 GiB`.
- **Risks & mitigations:** Stub drift -> run `generate-stubs` followed by `lint-and-test` (`stubtest` + `check_stub_types.py`).

## Testing Strategy

- **Differential equivalence tests (`ActiveOnly` vs `Full`):**
  - Across all 14 platform fixtures in `reversibility_invariants.rs` augmented with unapplied ACLs, nested orphaned object-groups, unreferenced route-maps, and disabled FortiOS policies: assert identical `Dataplane` RIBs, FIBs, `reachability()`, `unused_structures()`, `defined_structures()`, and `render_tree(RenderMode::Strict)` outputs.
- **Epistemic & hydration tests:**
  - Verify `UnknownsLedger` verdict remains `Proven` when dormant ACLs/policies reside in `ResidualConfig`, and transitions to `Conditional` only when genuinely unmodeled active commands are present.
  - Verify `test_filters` and `snap.fork()` lazy hydration both with `retain_residual=True` (in-memory `ResidualConfig`) and `retain_residual=False` (`DeviceSource` file backing).
- **Scale & deduplication regression tests:**
  - Verify `1,000` templated firewall configs (`5M` `NetworkObjectGroup`s + `1M` `ZonePolicyRule`s) deduplicate to `O(unique templates)` in `FleetPolicyStore` (`< 120 MiB` RSS).
- **Quality gates:**
  - `cargo fmt --check`
  - `cargo clippy --locked --workspace --lib -- -D warnings`
  - `cargo test --locked --workspace`
  - `uv run --no-sync ./scripts/build.py lint-and-test`
  - `uv run --no-sync mkdocs build --strict`
- **UI / browser E2E checks:** `n/a — hier_config is an embedded Rust/Python library with no web UI.`

## Observability

`n/a for live daemon metrics/alerts — hier_config runs in-process.` Deterministic counters are exposed through `NetworkSnapshot.memory_stats()` (`dormant_structures_count`, `unique_object_groups`, `total_object_group_bindings`, `unique_zone_policy_sets`, `interned_policy_bytes`) and `UnknownsLedgerQuestion().with_include_dormant(true)` so CI pipelines and future service wrappers can track orphan ratios and fleet template sharing.

## Security Considerations

Per the shared baseline `security.instructions.md`.

- **PCI scope:** **adjacent** — `hier_config` never handles cardholder data, but enterprise teams run firewall and router configurations from segmented environments through `hier_config` to prove least-privilege reachability and segmentation invariants.
- **Security implications:**
  - **Soundness of security proofs (CRITICAL):** If `ActiveOnly` lowering ever misclassified an *actively applied* deny ACL, zone policy, or BGP route-map as dormant and dropped it into `ResidualConfig`, reachability queries could report a **false-positive permit** (or worse, fail to flag an open path if a permit rule were dropped during excess-reachability analysis).
  - **Cyclic group DoS & cold-file hydration safety:** Cyclic `addrgrp` / `object-group` references could trigger infinite recursion during closure calculation; `DeviceSource` hydration must only read paths explicitly registered by the caller.
- **Controls/review:**
  - Centralize reference reachability in **one** audited `compute_active_structure_closure` function with cycle-safe visited sets, and enforce a differential CI gate asserting `Dataplane` + `SymbolicReachabilityEngine` equivalence between `LoweringMode::ActiveOnly` and `LoweringMode::Full` across all parity and multi-vendor suites.
  - Fail closed in `UnknownsLedger`: only subtrees explicitly parsed and validated as unreferenced/disabled definitions enter `dormant_roots`; any unrecognized command syntax inside or outside a policy block remains an active `UnknownEntry`.
  - Keep all repository test fixtures strictly on RFC 5737 / RFC 3849 documentation addresses with zero company-sensitive identifiers or credentials (`SecretValue` redaction preserved across `ResidualConfig` and `dormant_structures`).

## Open Questions

- [ ] **Default `LoweringMode` on standalone `NeutralConfig.from_hconfig()`:** Should `ActiveOnly` be the default only on `NetworkSnapshot` loaders (`load_files_parallel`, `load_devices_parallel`, `add_hconfig`) while standalone `NeutralConfig.from_hconfig()` defaults to `Full` (recommended for 100% backward compatibility with single-snippet inspection), or should `from_hconfig()` also default to `ActiveOnly`?
- [ ] **Policies bound exclusively to administratively `shutdown` interfaces:** Should bindings on `shutdown` interfaces stay in the active root set so `no shutdown` on a `snap.fork()` branch is $O(1)$ zero-parse (recommended, `< 0.5%` RAM impact), or should `shutdown` interfaces be treated as dormant roots hydrated on `no shutdown`?

## Cross-references

- [Dual-Stack IPv6 Symbolic Parity & 100M+ Route / ACL Scale Plan](ipv6-and-hundred-million-scale.md) — shipped `AclStore` (`CanonicalIpv4Acl`) and `RouteArena` architecture extended here to firewall objects and zone policies
- [Scaling to 1,000,000 Devices](../ideation/million-device-scale.md) — Cone-of-Influence and hot/cold state split ideation
- [Query Engine, Atomic Predicates & Fleet Symmetry](../ideation/query-engine-and-symmetry.md) — fleet template symmetry across branch/store firewalls
- Target modules: `crates/hier_config_ir/src/schema.rs`, `crates/hier_config_ir/src/codec.rs`, `crates/hier_config_codecs/src/platforms/fortinet_fortios.rs`, `crates/hier_config_topology/src/acl_intern.rs`, `crates/hier_config_questions/src/unknowns.rs`
