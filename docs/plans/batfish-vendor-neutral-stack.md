# Batfish-Equivalent Vendor-Neutral IR, Topology, and Reachability Stack — Planning Doc

> Drafted from the bundled `create-plan/references/plan-template.md` template (neither `docs/plans/template.md` nor `docs/planning/TEMPLATE.md` exists in this repository).

## Status

- **State:** ✅ Shipped
- **Owner:** hier_config maintainers (Andrew Edwards)
- **Last updated:** 2026-12-11
- **Workflow:** proactive
- **Related:** Branch `feat/vendor-neutral-topology` (based on `v4.0.0`, commit `56dd2ef0`)

On ship, route durable content to `docs/dev/` and `docs/user/`, register new user/developer pages in `mkdocs.yml`, and archive this plan to `docs/plans/archived/`.

## Problem Statement

`hier_config` v4 (`crates/hier_config_core` and `crates/hier_config_py`) parses vendor CLI, JSON, and XML configurations into an arena-backed `Tree`, computes syntax-aware remediations and rollbacks across 14 `Platform` variants, and exposes read-only per-device `ConfigView` / `InterfaceView` accessors. Network engineers and automation pipelines still hit three hard boundaries:

1. **No bidirectional vendor-neutral model or residual preservation:** `ConfigView` extracts a small read-only subset (`hostname`, `vlans`, `ipv4_interfaces`, `vrf`, `dot1q_mode`, `bundle_id`) and cannot emit a vendor `Tree`. Commands outside `ConfigView` have no neutral representation and no container to survive a `Vendor -> Neutral -> Vendor` round-trip.
2. **Single-device scope with no forwarding or policy verification:** `hier_config` diffs one device at a time. Operators can generate remediation commands and predict `HConfig.future()`, but cannot wire multiple device configurations into an L1/L2/L3 topology, compute per-VRF RIBs and FIBs, or assert end-to-end packet reachability, ACL behavior, and loop freedom the way Batfish does.
3. **No compatibility bridge to Batfish's test corpus:** Rebuilding Batfish-class network verification from scratch without leveraging Batfish's existing `testrigs/` snapshots and reference assertions risks subtle forwarding, ACL, and vendor-normalization divergences and requires hand-authoring thousands of test cases.

All new layers must be implemented in safe Rust (`#![forbid(unsafe_code)]`, Rust 2024 edition, MSRV `1.98`) as modular Cargo workspace crates atop `hier_config_core` 4.x, exposed incrementally through `crates/hier_config_py` with generated `.pyi` stubs, compliant with `deny.toml` permissive-license and multi-target wheel gates, and adding zero Python runtime dependencies beyond `pydantic>=2.9,<3`.

## Goals & Non-Goals

- **Goals:**
  - **Lossless same-vendor round-trip (`Platform X -> NeutralDeviceConfig -> Platform X`):** Loading any valid configuration on Tier-1 platforms (`CISCO_IOS`, `ARISTA_EOS`, `JUNIPER_JUNOS`), running `PlatformCodec::canonicalize_tree()`, lowering to `NeutralDeviceConfig`, and rendering back to `Platform X` yields an empty `Tree::remediation()` delta against the canonicalized input `Tree` by merging modeled neutral constructs with an attached residual `Tree` of unmodeled commands under shared canonical parent headers.
  - **Fail-closed cross-vendor translation (`Platform X -> NeutralDeviceConfig -> Platform Y`):** Rendering to `Y != X` succeeds when the residual `Tree` is empty, fails closed by default (`RenderMode::Strict`) with a structured `RenderError::UnmodeledVendorResiduals` listing every residual command lineage (with secret patterns redacted) when residuals exist, and supports an explicit `RenderMode::AuditDropResidual` returning `(Tree, ResidualReport)` for migration gap analysis.
  - **Monotonic vendor-neutral coverage growth:** Expanding neutral IR fields and platform codecs moves vendor commands out of `residual` into typed `NeutralConfig` structures without changing public workflow APIs, measured by a per-platform residual-line ratio over fixture corpora.
  - **Multi-device topology and deterministic L2/L3/ACL dataplane (Milestones B–C):** Assemble multiple `NeutralDeviceConfig` instances into an immutable `NetworkSnapshot`, resolve explicit L1 links plus inferred L2 VLAN/trunk/LAG and L3 IPv4/IPv6 adjacencies, synthesize per-VRF connected/static RIBs and LPM FIBs, and evaluate both hop-by-hop concrete `traceroute` and symbolic BDD header-space `reachability` / `filterLineReachability`.
  - **Dynamic control-plane & Batfish question parity (Milestones D–E):** Layer deterministic fixed-point OSPF and eBGP/iBGP + route-policy convergence, Batfish-equivalent questions and assertions (`reachability`, `differentialReachability`, `traceroute`, `testFilters`, `filterLineReachability`, `routes`, `edges`, `undefinedReferences`, `unusedStructures`, `bgpSessionCompatibility`), and a Rust translation layer (`crates/hier_config_batfish_compat`) that executes upstream Batfish `testrigs/` and reference tests without rewriting them.
  - **Incremental Python bindings:** Expose each crate's types and workflows through `crates/hier_config_py` and `hier_config/_hier_config_rust.pyi` per milestone while preserving `pydantic` as the sole Python runtime dependency and maintaining >=90% Rust line coverage and >=95% Python coverage.
- **Non-Goals:**
  - Breaking or deprecating any existing `hier_config` v3 or v4 public API (`HConfig`, `HConfigChild`, `WorkflowRemediation`, `ConfigView`, `get_hconfig`), or building `hier_config_ir` on top of `hier_config_core::view` (`ConfigView` remains untouched, guarded by a differential parity test on overlapping fields).
  - Silently dropping, ignoring, or emitting comment placeholders for unmodeled vendor commands during default cross-vendor rendering.
  - Embedding a JVM, linking Batfish Java libraries, or requiring `pybatfish` or network access at runtime.
  - Simulating hardware ASIC TCAM exhaustion, optical link budgets, or transient sub-second routing protocol timer races (analysis targets steady-state control/data-plane semantics, matching Batfish).
  - Expanding all 14 `hier_config` platforms simultaneously before `CISCO_IOS`, `ARISTA_EOS`, and `JUNIPER_JUNOS` pass end-to-end round-trip and Batfish parity gates.

## Options Considered

### Option A — Layered Cargo Crates over `hier_config_core::Tree` with Residual Subtree Anchors

- **Sketch:** Split the stack into focused Rust workspace crates (`hier_config_ir`, `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions`, `hier_config_batfish_compat`) atop `hier_config_core`, plus incremental bindings in `hier_config_py`. Lowering walks an `HConfig` `Tree`, marks consumed `NodeId`s in a bitset, populates typed `NeutralConfig` structs, and projects all unconsumed leaves with their ancestor container headers into a `ResidualConfig` backed by `hier_config_core::Tree`. Same-vendor rendering synthesizes a target `Tree` from `NeutralConfig` and merges `residual.tree` via `hier_config_core`'s native merge and driver ordering rules; cross-vendor rendering enforces `RenderMode::Strict` or `RenderMode::AuditDropResidual`.
- **Pros/cons:** Reuses `hier_config_core`'s battle-tested CLI/Junos-set/JSON/XML parsers, driver negation/idempotency/ordering rules, and `remediation()` verifier; preserves exact hierarchical context for unmodeled child commands inside partially modeled sections (e.g., an unmodeled `storm-control` line inside a modeled `interface GigabitEthernet0/1`); enforces clean compile-time boundaries across IR, topology, dataplane, questions, and Batfish test translation. Trade-off: platform codecs must track consumed `NodeId`s explicitly so container headers (such as `interface ...` or `router bgp ...`) are retained in `residual.tree` if and only if unconsumed descendants remain.
- **Cost/risk:** Medium-high multi-milestone effort, but strictly incremental and reversible per crate; zero impact on existing remediation hot paths.

### Option B — Standalone Vendor Lexer/Parser Suite into a Monolithic VI Model

- **Sketch:** Mirror Batfish's Java architecture directly by adding standalone per-vendor PEG/ANTLR-style parsers in a single Rust crate that parse raw configuration strings straight into a monolithic vendor-independent (VI) struct, storing unrecognized lines as flat `(line_number, String)` pairs outside `hier_config_core::Tree`.
- **Pros/cons:** Aligns closely with Batfish's grammar-per-vendor layout, but duplicates `hier_config_core`'s indentation, banner, brace, and Junos set-command parsers; loses hierarchical parent lineage on unrecognized commands (making lossless `Neutral -> Vendor` reconstruction brittle when unmodeled commands sit nested inside modeled stanzas); cannot use `Tree::remediation()` or `HConfig` views on residuals; and concentrates compile time in one large crate.
- **Cost/risk:** High upfront parser duplication cost and high risk of divergence between `hier_config` remediation parsing and analysis parsing on the same config text.

### Option C — Do nothing

- **Sketch:** Keep `hier_config` v4 scoped strictly to single-device syntax diffing, remediation generation, `HConfig.future()`, and read-only `ConfigView` accessors; leave vendor-neutral modeling and multi-device reachability verification to external tools such as Batfish (JVM + `pybatfish`).
- **Pros/cons:** Zero engineering or maintenance cost in `hier_config`, but forces users into a separate JVM service to validate whether `hier_config`-generated remediations break reachability or shadow ACLs, provides no bidirectional vendor-neutral config translation, and leaves `ConfigView` a dead-end read-only facade.
- **Cost/risk:** Zero implementation cost; permanent capability gap for multi-vendor translation and pre-deployment network verification.

### Recommendation

Adopt **Option A**. Layering dedicated Rust crates directly over `hier_config_core::Tree` satisfies the user's multi-crate Rust requirement, makes `ResidualConfig` a genuine `HConfig` (`Tree`) that composes naturally with `Tree::merge()` and `Tree::remediation()`, guarantees single-parser consistency between remediation and network verification, and keeps Batfish-specific testrig translation isolated in `crates/hier_config_batfish_compat`. We accept the discipline of explicit `NodeId` consumption tracking in each platform lowering pass because it buys mathematically verifiable same-vendor round-tripping from day one.

## Proposed Solution

### 1. Workspace Crate Architecture

Extend `[workspace] members` in `Cargo.toml` with five pure-Rust crates (`#![forbid(unsafe_code)]`, inheriting `[workspace.lints]`) beneath the existing `crates/` hierarchy:

| Crate | Publishable | Responsibility | Workspace Dependencies |
|-------|-------------|----------------|------------------------|
| `crates/hier_config_core` | Yes (existing) | Arena `Tree`, `Driver`, `Platform`, parser, remediation, `ConfigView` | None (leaf crate) |
| `crates/hier_config_ir` | Yes | `NeutralConfig`, `ResidualConfig` (`Tree`), `PlatformCodec` trait, Tier-1 codecs (`CISCO_IOS`, `ARISTA_EOS`, `JUNIPER_JUNOS`), canonical interface/IP/ACL/routing types | `hier_config_core` |
| `crates/hier_config_topology` | Yes | `NetworkSnapshot`, `HostEndpoint`, explicit L1 wiring, L2 VLAN/trunk/LAG broadcast-domain builder, L3 subnet/P2P adjacency graph | `hier_config_core`, `hier_config_ir` |
| `crates/hier_config_dataplane` | Yes | Per-VRF RIBs, fixed-point OSPF/BGP convergence, LPM FIB tries, pure-Rust BDD header-space engine, stateless ACL/NAT evaluator, `TracerouteEngine` | `hier_config_ir`, `hier_config_topology` |
| `crates/hier_config_questions` | Yes | Batfish-analogous `Question` implementations, tabular `AnswerTable` schema, and `Assertion` evaluators | `hier_config_ir`, `hier_config_topology`, `hier_config_dataplane` |
| `crates/hier_config_batfish_compat` | `publish = false` | Batfish `testrigs/` snapshot loader (`configs/`, `hosts/`, `batfish/layer1_topology.json`), vendor header detector, ref-test/question JSON translator, parity scoreboard | `hier_config_core`, `hier_config_ir`, `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions` |
| `crates/hier_config_py` | `publish = false` (wheel cdylib) | PyO3 bindings (`NeutralConfig`, `NetworkSnapshot`, `TracerouteResult`, `ReachabilityResult`, question/assertion runners) + `pyo3-stub-gen` metadata | `hier_config_core`, `hier_config_ir`, `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions` |

### 2. Vendor-Neutral IR & Residual `Tree` Mechanics (`crates/hier_config_ir`)

- **`NeutralDeviceConfig` envelope:**
  - `model: NeutralConfig` — vendor-neutral device model containing `hostname: Option<String>`, `vrfs: BTreeMap<VrfName, NeutralVrf>`, `vlans: BTreeMap<VlanId, NeutralVlan>`, `interfaces: BTreeMap<InterfaceName, NeutralInterface>`, `ipv4_acls: BTreeMap<AclName, IpAccessList>`, `ipv6_acls: BTreeMap<AclName, Ipv6AccessList>`, `prefix_lists: BTreeMap<String, PrefixList>`, `route_policies: BTreeMap<String, RoutePolicy>`, `defined_structures: BTreeSet<StructureId>`, and `structure_references: Vec<StructureRef>`. Modeled credentials (such as BGP MD5 keys) are wrapped in `SecretValue`, which redacts cleartext in `Debug`, `Display`, error payloads, and default `to_json()` unless `include_secrets = true` or vendor `Tree` emission is invoked.
  - `residual: ResidualConfig` — holds `source_platform: Option<Platform>` and `tree: hier_config_core::Tree`. When constructed programmatically without vendor lowering, `source_platform` is `None` and `residual.tree` is empty.
  - **Independence from `ConfigView`:** `hier_config_ir` implements its own typed lowering codecs rather than building on `hier_config_core::view`, avoiding regressions on v4 views while enforcing a differential parity test asserting `NeutralConfig` matches `ConfigView` on overlapping fields (`hostname`, `vlans`, `vrf`, `ipv4_interfaces`, `dot1q_mode`, `bundle_id`).
- **Pre-lowering canonicalization & consumption-tracked lowering (`lower_tree(tree: &Tree) -> Result<NeutralDeviceConfig, LowerError>`):**
  - First, `PlatformCodec::canonicalize_tree(tree)` normalizes abbreviated vendor section headers and tokens (for example, `interface Gi0/1` -> `interface GigabitEthernet0/1` and named L4 port aliases -> numeric ports) on a cloned `Tree`. This guarantees that `PlatformCodec::emit` and `ResidualConfig.tree` share identical parent stanza headers when partially modeled sections are merged back together.
  - Next, a `ConsumedNodes` bitset (indexed by `NodeId` on the canonicalized `Tree`) tracks every leaf and childless stanza consumed by `PlatformCodec::lower`.
  - Finally, `ResidualBuilder::project_unconsumed(&canonical_tree, &consumed)` builds `residual.tree` containing every unconsumed node along with its minimal canonical ancestor lineage path from `root`. Structural parent lines remain valid `Tree` scaffolding so `residual.tree` is a first-class `HConfig` tree.
- **Bidirectional rendering (`render_tree(config: &NeutralDeviceConfig, target: Platform, mode: RenderMode) -> Result<RenderOutput, RenderError>`):**
  - `PlatformCodec::emit(&config.model)` produces a canonical vendor `Tree` for `target` (for `JUNIPER_JUNOS`, emitting `set ...` lines compatible with `hier_config_core`'s Junos driver).
  - **Case 1 — Empty residual (`config.residual.is_empty()`):** Returns `RenderOutput { tree: emitted, dropped_residual: None }` for any `target` platform.
  - **Case 2 — Same-vendor residual (`config.residual.source_platform == Some(target)`):** Merges `config.residual.tree` into `emitted` and applies driver `ordering` weights so vendor-specific residual lines reappear inside their exact canonical parent stanzas. Invariant: `codec.canonicalize_tree(&source_tree).remediation(&rendered_tree)` produces zero lines, and `lower_tree(&rendered_tree)?.model == config.model`.
  - **Case 3 — Cross-vendor residual (`config.residual.source_platform != Some(target)` and non-empty):**
    - `RenderMode::Strict` (default): returns `Err(RenderError::UnmodeledVendorResiduals { source_platform, target_platform: target, residual_count, sample_lineages })`, redacting known secret-bearing command tokens in `sample_lineages`.
    - `RenderMode::AuditDropResidual`: returns `Ok(RenderOutput { tree: emitted, dropped_residual: Some(config.residual.tree.clone()) })` so callers can inspect the exact `HConfig` tree of unmodeled vendor commands blocking lossless migration.

### 3. Topology Synthesis (`crates/hier_config_topology`)

- **`NetworkSnapshot`:** Immutable collection of named `NeutralDeviceConfig` nodes, optional `HostEndpoint` definitions (interface IP, gateway, optional iptables ACL), and optional explicit `Layer1Topology` edges (`(NodeInterface, NodeInterface)`).
- **Three-layer graph derivation:**
  1. **L1 physical graph:** Filters configured `Layer1Topology` edges by administrative status (`NeutralInterface::enabled`).
  2. **L2 switching & LAG graph:** Aggregates member ports into `Port-Channel` / `ae` bundles, evaluates access/trunk VLAN memberships (`native_vlan`, `allowed_vlans`), and connects switched VLAN domains to L3 SVIs (`Vlan<N>` / `irb.<N>`).
  3. **L3 adjacency graph:** Matches IPv4 (`/30`, `/31`, broadcast subnet) and IPv6 link/global prefixes across L1/L2-reachable interfaces (or globally across shared subnets when explicit L1 wiring is absent, matching Batfish's default L3 inference).

### 4. Dataplane & Symbolic Reachability (`crates/hier_config_dataplane`)

- **Control-plane RIB engine:**
  - **Milestones B–C:** Per-VRF connected routes, interface/IP/discard static routes, recursive next-hop resolution, administrative distance ranking, and deterministic ECMP next-hop sets.
  - **Milestone D:** Iterative fixed-point message-passing convergence for OSPF (intra-area, inter-area, external E1/E2) and BGP (eBGP/iBGP, local-pref, AS-path length, MED, IGP cost, `RoutePolicy` import/export transforms). Iteration count is capped by `MAX_CONTROL_PLANE_ITERATIONS` to guarantee termination on oscillating policies.
- **FIB & concrete `TracerouteEngine`:**
  - Compiles each `(Device, VRF)` RIB into an immutable radix-trie FIB mapping prefixes to `FibAction` (`Forward`, `DeliverToSubnet`, `Accept`, `DropNullRoute`, `NextVrf`).
  - Simulates concrete `Flow` packets hop-by-hop with ingress/egress `IpAccessList` evaluation, ECMP branching, TTL decrement, and loop history detection, returning `Vec<Trace>` with Batfish-aligned `FlowDisposition` variants (`Accepted`, `DeliveredToSubnet`, `ExitsNetwork`, `DeniedIn`, `DeniedOut`, `NoRoute`, `NullRouted`, `NeighborUnreachable`, `Loop`, `InsufficientInfo`).
- **Pure-Rust BDD Header-Space Engine:**
  - Implements a compact (~400–600 LOC), zero-external-dependency, arena-allocated Reduced Ordered Binary Decision Diagram (`BddArena`, `#![forbid(unsafe_code)]`) inside `crates/hier_config_dataplane` supporting `ite`, boolean connectives, and existential quantification over packet header bits (IPv4/IPv6 src/dst, IP protocol, L4 src/dst ports, ICMP type/code, TCP flags), avoiding external solver crate churn and MSRV drift.
  - Compiles `IpAccessList` lines into BDD predicates in a single top-down pass (directly answering `filterLineReachability` / shadowed-line detection and `searchFilters`) and composes edge transition relations across the FIB graph to answer all-packets `reachability` and two-snapshot `differentialReachability` (including `HConfig` vs `HConfig.future(remediation)` blast-radius checks).

### 5. Questions, Assertions & Batfish Compatibility (`crates/hier_config_questions`, `crates/hier_config_batfish_compat`)

- **`Question` & `Assertion` API:** Strongly typed question structs (`TracerouteQuestion`, `ReachabilityQuestion`, `DifferentialReachabilityQuestion`, `TestFiltersQuestion`, `FilterLineReachabilityQuestion`, `RoutesQuestion`, `EdgesQuestion`, `UndefinedReferencesQuestion`, `UnusedStructuresQuestion`, `BgpSessionCompatibilityQuestion`) produce `AnswerTable` records serializable via `serde_json` and checkable with composable `Assertion`s (`assert_all_flows_accepted`, `assert_no_flows_accepted`, `assert_no_shadowed_filter_lines`, `assert_zero_undefined_references`).
- **Batfish translation layer (`crates/hier_config_batfish_compat`):**
  - `BatfishSnapshotLoader` ingests standard Batfish testrig directories (`configs/`, `hosts/`, `batfish/layer1_topology.json`), maps Batfish vendor headers (`! RANCID-CONTENT-TYPE: cisco-nx`, `arista`, `juniper`, etc.) to `hier_config_core::Platform`, lowers configs via `hier_config_ir`, and constructs a `NetworkSnapshot`.
  - `BatfishRefTestRunner` translates Batfish's declarative `tests/` corpus (`questions/*.json` + `.ref` expected answer files) directly in Rust into `hier_config_questions` calls, while an offline helper script (`scripts/extract_batfish_specs.py`) exports curated upstream JUnit / `pybatfish` testrig assertions into canonical JSON test specs so Rust never parses Java or Python test ASTs at runtime. Both emit a `ParityReport` (`passed`, `failed`, `unsupported_feature_skipped`) so CI enforces zero regressions on supported testrigs while tracking coverage growth against a pinned upstream Batfish commit.
  - Offline smoke testrigs (Apache-2.0 attributed) live in `testdata/batfish/` for fast `cargo test --locked --workspace --all-features`; full upstream corpus runs use a gitignored `.cache/batfish-corpus/` populated by an explicit developer/CI helper script.

### 6. Python Facade & Typing (`crates/hier_config_py`, `hier_config/`)

- Expose `NeutralConfig` (wrapping `NeutralDeviceConfig`, with `.residual_config -> HConfig`, `.from_hconfig(hconfig)`, `.to_hconfig(platform, *, strict=True)`), `NetworkSnapshot`, `Flow`, `Trace`, and question/assertion helpers through `crates/hier_config_py` and thin Python re-export modules (`hier_config/neutral.py`, `hier_config/topology.py`, `hier_config/questions.py`).
- Annotate every binding with `pyo3-stub-gen` metadata and regenerate `hier_config/_hier_config_rust.pyi` via `uv run --no-sync ./scripts/build.py generate-stubs`. No new Python dependencies are added (`pydantic` remains the only runtime dependency).

## Visual Overview

```mermaid
flowchart LR
    subgraph Before["Current v4.0 Stack"]
        RawA["Vendor Config Text / JSON / XML"] --> CoreA["hier_config_core::Tree"]
        CoreA --> RemA["Remediation / Future / Diff"]
        CoreA --> ViewA["Read-Only ConfigView"]
    end

    subgraph After["Proposed Multi-Crate v4.x Stack"]
        RawB["Vendor Configs + Batfish Testrigs"] --> CoreB["hier_config_core (Tree + Drivers)"]
        CoreB <-->|"lower / render (Strict or Audit)"| IR["hier_config_ir (NeutralConfig + Residual Tree)"]
        IR --> Topo["hier_config_topology (L1 / L2 / L3 Snapshot)"]
        Topo --> DP["hier_config_dataplane (RIB / FIB / BDD / Traceroute)"]
        DP --> Q["hier_config_questions (Questions + Assertions)"]
        BF["hier_config_batfish_compat (Testrig + RefTest Translator)"] --> Topo
        BF --> Q
        IR --> Py["hier_config_py (PyO3 + .pyi Stubs)"]
        Topo --> Py
        Q --> Py
    end
```

## Phased Implementation Plan

### Milestone A — Vendor-Neutral IR Foundation & Bidirectional Tier-1 Codecs

- **Exit check:** `cargo test --locked --workspace --all-features && uv run --no-sync ./scripts/build.py lint-and-test`

#### Phase 1 — Scaffold `hier_config_ir` Crate, Core Neutral Schema, and Residual Envelope (M)

- **Scope:** Create `crates/hier_config_ir` in the Cargo workspace with core IP/prefix/interface/VRF/VLAN/ACL/static-route types, `SecretValue` redaction wrapper, `ConsumedNodes` bitset, `ResidualConfig` projection over `hier_config_core::Tree`, and `PlatformCodec` (`canonicalize_tree`, `lower`, `emit`) / `RenderMode` traits.
- **Target files:** `Cargo.toml`, `crates/hier_config_ir/Cargo.toml`, `crates/hier_config_ir/src/lib.rs`
- **Actions:** Register `crates/hier_config_ir` in `[workspace] members` and `[workspace.dependencies]`; implement `#![forbid(unsafe_code)]` neutral model structs (`NeutralDeviceConfig`, `NeutralConfig`, `SecretValue`, `ResidualConfig`, `RenderMode`, `RenderOutput`, `RenderError`); implement `ConsumedNodes` and `ResidualConfig::from_unconsumed(&Tree, &ConsumedNodes)` preserving canonical ancestor section lineages; enforce `RenderMode::Strict` (with secret-token redaction in error summaries) vs `RenderMode::AuditDropResidual` in `render_tree`.
- **Acceptance criteria:** Unit tests verify `ResidualConfig` preserves nested unconsumed commands with parent stanzas, `SecretValue` and `RenderError` redact secrets in `Debug`/`Display`/JSON by default, `RenderMode::Strict` rejects cross-platform rendering when residuals exist, and `cargo test --locked --package hier_config_ir` + `cargo clippy --locked --all-targets --all-features -- -D warnings` exit 0.
- **Feature flag:** none
- **Risks & mitigations:** Container headers with all children consumed could leak as empty sections into `residual.tree` / prune any container node whose subtree contains zero unconsumed leaves.

#### Phase 2 — Implement Bidirectional `CISCO_IOS` Codec, Tree Canonicalizer & `ConfigView` Parity Suite (M)

- **Scope:** Deliver `canonicalize_tree`, lowering, and rendering for `Platform::CiscoIos` covering hostname, VRFs, VLANs, physical/subinterface/SVI/Port-Channel interfaces, IPv4/IPv6 addresses, dot1q access/trunk settings, static routes, and standard/extended IPv4/IPv6 ACLs, plus differential parity checks against `ConfigView`.
- **Target files:** `crates/hier_config_ir/src/platforms/cisco_ios.rs`, `crates/hier_config_ir/src/platforms/mod.rs`, `crates/hier_config_ir/tests/roundtrip_cisco_ios.rs`
- **Actions:** Implement `CiscoIosCodec::canonicalize_tree` (expanding abbreviated headers such as `interface Gi0/1` -> `interface GigabitEthernet0/1` and canonicalizing port/mask spellings prior to lowering so neutral emission and `ResidualConfig.tree` merge under identical headers), `lower`, and `emit`; add `proptest` round-trip tests asserting `canonicalize_tree(&source).remediation(&rendered)` is empty for partially modeled configs, and assert `NeutralConfig` matches `hier_config_core::config_view` on all overlapping IOS view fields.
- **Acceptance criteria:** `cargo test --locked --package hier_config_ir --test roundtrip_cisco_ios` passes with zero remediation diff against canonicalized `tests/` IOS fixtures (including mixed modeled + residual child lines under `Gi0/1`) and 100% `ConfigView` field agreement.
- **Feature flag:** none
- **Risks & mitigations:** Incomplete IOS interface prefix table leaving obscure interface types unexpanded / cover all standard IOS interface prefixes (`Fa`, `Gi`, `Te`, `Twe`, `Fo`, `Hu`, `Po`, `Lo`, `Vl`, `Tu`) with unit tests.

#### Phase 3 — Implement Bidirectional `ARISTA_EOS` and `JUNIPER_JUNOS` Codecs + Cross-Vendor Matrix (M)

- **Scope:** Add `AristaEosCodec` and set-style `JuniperJunosCodec`, proving both same-vendor lossless residual round-trip and clean cross-vendor translation (`IOS <-> EOS <-> Junos`) when residuals are empty.
- **Target files:** `crates/hier_config_ir/src/platforms/arista_eos.rs`, `crates/hier_config_ir/src/platforms/juniper_junos.rs`, `crates/hier_config_ir/tests/cross_vendor_tier1.rs`
- **Actions:** Implement `AristaEosCodec` (EOS VRF/interface/LAG/ACL syntax) and `JuniperJunosCodec` (lowering and emitting `set ...` trees parsed by `Platform::JuniperJunos`, mapping Junos `unit` subinterfaces, `routing-instances`, `rib-groups`/static routes, and `firewall family inet/inet6 filter` terms); test all 6 ordered cross-vendor pairs across residual-free configs and verify `RenderError::UnmodeledVendorResiduals` when vendor-specific lines remain.
- **Acceptance criteria:** `cargo test --locked --package hier_config_ir` exits 0 with >=90% line coverage via `cargo llvm-cov --locked --package hier_config_ir --fail-under-lines 90`.
- **Feature flag:** none
- **Risks & mitigations:** Junos firewall filters use named terms with `from`/`then` blocks rather than numbered lines / model `IpAccessList` as ordered named/numbered `AclLine` entries so both IOS/EOS sequence lines and Junos terms round-trip cleanly.

#### Phase 4 — Expose `NeutralConfig` in `hier_config_py` with Generated Stubs (M)

- **Scope:** Bind `NeutralConfig` and `RenderMode` into `hier_config` Python API with full `.pyi` stub generation and wheel-typing validation.
- **Target files:** `crates/hier_config_py/Cargo.toml`, `crates/hier_config_py/src/neutral.rs`, `hier_config/neutral.py`
- **Actions:** Add `PyNeutralConfig` (`from_hconfig`, `to_hconfig`, `residual_config`, `source_platform`, `to_json`) in `crates/hier_config_py`, wire into `crates/hier_config_py/src/lib.rs` and `hier_config/__init__.py`, run `uv run --no-sync ./scripts/build.py generate-stubs`, and add unit/typing tests in `tests/unit/test_neutral.py`.
- **Acceptance criteria:** `uv run --no-sync maturin develop --release --locked && uv run --no-sync ./scripts/build.py lint-and-test` exits 0 with >=95% Python coverage.
- **Feature flag:** none
- **Risks & mitigations:** Stub drift or erased PyO3 types failing `stubtest` / supply explicit `#[gen_stub(...)]` annotations and verify with `check-stubs` and `stubtest`.

### Milestone B — Multi-Device Topology & Static/Connected/ACL Dataplane

- **Exit check:** `cargo test --locked --workspace --all-features && cargo clippy --locked --all-targets --all-features -- -D warnings`

#### Phase 5 — Create `hier_config_topology` with L1, L2 VLAN/LAG, and L3 Adjacency Graphs (M)

- **Scope:** Implement `NetworkSnapshot`, `HostEndpoint`, explicit L1 link ingestion, L2 VLAN/trunk/LAG domain resolution, and L3 IPv4/IPv6 adjacency inference.
- **Target files:** `Cargo.toml`, `crates/hier_config_topology/Cargo.toml`, `crates/hier_config_topology/src/lib.rs`
- **Actions:** Add `crates/hier_config_topology` to workspace; implement `Layer1Topology`, `Layer2Topology` (LAG bundle collapse, access/trunk VLAN intersection, SVI attachment), and `Layer3Topology` (subnet & `/31` point-to-point peering scoped by L1/L2 reachability when L1 edges are supplied, or global subnet matching otherwise).
- **Acceptance criteria:** Unit and multi-vendor topology integration tests prove shutdown interfaces drop L1/L2/L3 edges, mismatched native/tagged VLANs do not form L3 adjacencies, and `cargo llvm-cov --locked --package hier_config_topology --fail-under-lines 90` exits 0.
- **Feature flag:** none
- **Risks & mitigations:** `/31` RFC 3021 point-to-point links have no broadcast/network host exclusion whereas `/24` subnets exclude network/broadcast addresses / handle `/31` and `/32` unnumbered/loopback cases explicitly in prefix matching.

#### Phase 6 — Create `hier_config_dataplane` RIB/FIB Synthesis & Concrete `TracerouteEngine` (M)

- **Scope:** Build per-VRF connected/static RIB resolution, LPM radix-trie FIB compilation, stateless IPv4/IPv6 ACL evaluation, and hop-by-hop `TracerouteEngine`.
- **Target files:** `Cargo.toml`, `crates/hier_config_dataplane/Cargo.toml`, `crates/hier_config_dataplane/src/lib.rs`
- **Actions:** Implement connected and static route installation (recursive next-hops, admin distance, ECMP, Null0, VRF route leaking), LPM FIB lookup, 5-tuple + TCP-flags `AclEvaluator`, and `TracerouteEngine` producing multi-path `Trace` trees with all Batfish `FlowDisposition` states and loop detection.
- **Acceptance criteria:** Multi-router IOS/EOS/Junos tests verify ECMP splits, ingress/egress `DeniedIn`/`DeniedOut`, `NullRouted`, `Loop`, and VRF isolation; `cargo test --locked --package hier_config_dataplane` exits 0.
- **Feature flag:** none
- **Risks & mitigations:** Cyclic recursive static routes or forwarding loops causing unbounded traversal / guard RIB recursion depth and track visited `(Node, Vrf, Iface, Flow)` states per trace branch with a hard hop cap.

#### Phase 7 — Implement Self-Contained Safe-Rust `BddArena` for Symbolic Reachability & ACL Analysis (M)

- **Scope:** Build a compact (~400–600 LOC), zero-dependency Reduced Ordered Binary Decision Diagram engine (`BddArena`) in `hier_config_dataplane` for symbolic all-packets reachability, differential reachability, and ACL line shadowing analysis.
- **Target files:** `crates/hier_config_dataplane/src/bdd.rs`, `crates/hier_config_dataplane/src/symbolic.rs`, `crates/hier_config_dataplane/tests/symbolic_reachability.rs`
- **Actions:** Implement `#![forbid(unsafe_code)]` `BddArena` (`ite`, `and`, `or`, `not`, existential quantification over 5-tuple header bit-vectors) with hash-consed unique table and operation cache; compile IPv4/IPv6 header constraints and `IpAccessList` lines to BDDs; compute forward/backward reachable header-space sets across FIB edges and cross-check concrete witness flows picked from BDD satisfying assignments via `TracerouteEngine`.
- **Acceptance criteria:** Property tests confirm every concrete `Flow` witness extracted from symbolic `reachability` produces the identical `FlowDisposition` in `TracerouteEngine`, and `cargo llvm-cov --locked --package hier_config_dataplane --fail-under-lines 90` passes.
- **Feature flag:** none
- **Risks & mitigations:** Pathological ACL port-range cross-products exploding BDD node count / interleave source/destination bit ordering and enforce a configurable `max_bdd_nodes` budget returning a typed `AnalysisLimitExceeded` error instead of OOM.

### Milestone C — Questions, Assertions & Batfish Test Translation Layer

- **Exit check:** `cargo test --locked --workspace --all-features && uv run --no-sync ./scripts/build.py lint-and-test`

#### Phase 8 — Create `hier_config_questions` with Core Questions & Assertion Evaluators (M)

- **Scope:** Implement Batfish-analogous question runners (`traceroute`, `reachability`, `differentialReachability`, `testFilters`, `filterLineReachability`, `routes`, `edges`, `undefinedReferences`, `unusedStructures`) and structured `Assertion`s.
- **Target files:** `Cargo.toml`, `crates/hier_config_questions/Cargo.toml`, `crates/hier_config_questions/src/lib.rs`
- **Actions:** Define typed `Question` requests, `AnswerTable` rows with deterministic sorting and JSON serialization, and `Assertion` helpers including `DifferentialReachabilityQuestion` comparing two snapshots (such as running vs `HConfig.future()`).
- **Acceptance criteria:** `cargo test --locked --package hier_config_questions` and `cargo llvm-cov --locked --package hier_config_questions --fail-under-lines 90` exit 0.
- **Feature flag:** none
- **Risks & mitigations:** Non-deterministic hash iteration order causing flaky `AnswerTable` diffs / use `BTreeMap`/`BTreeSet` or canonical row sorting before returning `AnswerTable`.

#### Phase 9 — Create `hier_config_batfish_compat` Declarative Ref-Test Runner & Spec Extractor (M)

- **Scope:** Build the Batfish snapshot loader and declarative `questions/*.json` + `.ref` answer runner in Rust, plus an offline extractor script for curated JUnit/`pybatfish` assertions and Apache-2.0 smoke fixtures in `testdata/batfish/`.
- **Target files:** `crates/hier_config_batfish_compat/Cargo.toml`, `crates/hier_config_batfish_compat/src/lib.rs`, `scripts/extract_batfish_specs.py`
- **Actions:** Implement `BatfishSnapshotLoader` (`configs/`, `hosts/*.json`, `batfish/layer1_topology.json`, RANCID/Batfish vendor header detection, path-traversal guards) and `BatfishRefTestRunner` directly executing Batfish declarative `questions/*.json` + `.ref` expected answers and canonical JSON specs exported by `scripts/extract_batfish_specs.py`; commit compact Apache-2.0 attributed smoke testrigs (with `NOTICE` provenance) under `testdata/batfish/`.
- **Acceptance criteria:** `cargo test --locked --package hier_config_batfish_compat` passes offline in sandbox executing the `testdata/batfish/` static/ACL/VLAN testrigs end-to-end without rewriting upstream snapshot configs.
- **Feature flag:** none
- **Risks & mitigations:** Upstream Batfish testrigs contain vendor features not yet modeled in Milestone C / classify test outcomes into `Passed`, `Failed` (hard CI failure), and `SkippedUnmodeled` (gated against regression via a committed baseline count).

#### Phase 10 — Expose `NetworkSnapshot`, Questions, and Assertions in `hier_config_py` (M)

- **Scope:** Bind topology construction, reachability/traceroute/filter questions, and assertion checks to Python `hier_config` with `.pyi` stubs.
- **Target files:** `crates/hier_config_py/src/topology.rs`, `crates/hier_config_py/src/questions.rs`, `hier_config/topology.py`
- **Actions:** Add PyO3 wrappers for `NetworkSnapshot`, `Flow`, `Trace`, question runners, and `WorkflowRemediation` differential-reachability helper; regenerate `hier_config/_hier_config_rust.pyi`; add Python unit/integration tests and wheel-typing positive/negative cases in `tests/typing/`.
- **Acceptance criteria:** `uv run --no-sync maturin develop --release --locked && uv run --no-sync ./scripts/build.py lint-and-test` exits 0 and `scripts/check_declared_dependencies.py` passes with zero extra dependencies.
- **Feature flag:** none
- **Risks & mitigations:** Expanding Python public API without consumer wheel typing coverage / add positive and negative cases to `tests/typing/positive.py.txt` and `tests/typing/negative.py.txt`.

### Milestone D — Dynamic Control Plane (OSPF, BGP, Route Policies) & Remaining Platforms

- **Exit check:** `cargo test --locked --workspace --all-features && uv run --no-sync ./scripts/build.py lint-and-test`

#### Phase 11 — Extend IR, Codecs, and Dataplane with OSPF, BGP, and `RoutePolicy` Convergence (M)

- **Scope:** Model OSPF, eBGP/iBGP, prefix-lists, communities, AS-path matchers, and `RoutePolicy` statements across Tier-1 codecs and compute fixed-point RIB convergence plus `bgpSessionCompatibility` / `ospfSessionCompatibility` questions.
- **Target files:** `crates/hier_config_ir/src/routing.rs`, `crates/hier_config_dataplane/src/control_plane.rs`, `crates/hier_config_questions/src/routing_sessions.rs`
- **Actions:** Add OSPF/BGP/route-policy lowering and emission for `CISCO_IOS`, `ARISTA_EOS`, and `JUNIPER_JUNOS`; implement bounded iterative RIB message passing in `hier_config_dataplane`; enable BGP/OSPF Batfish testrigs in `hier_config_batfish_compat` and ratify the increased parity baseline.
- **Acceptance criteria:** Multi-AS BGP + OSPF Batfish testrigs converge to expected FIBs and session-status tables; `cargo test --locked --workspace --all-features` exits 0.
- **Feature flag:** none
- **Risks & mitigations:** BGP wedgies or mutually recursive route-maps preventing convergence / enforce `MAX_CONTROL_PLANE_ITERATIONS` and surface non-convergent nodes in `DataplaneReport`.

#### Phase 12 — Expand `PlatformCodec` Coverage to Cisco NX-OS, Cisco IOS-XR, VyOS, FortiOS, and Remaining Platforms (M)

- **Scope:** Implement `PlatformCodec` (`lower` + `emit` + residual round-trip) for the remaining `hier_config` `Platform` variants (`CISCO_NXOS`, `CISCO_XR`, `VYOS`, `FORTINET_FORTIOS`, `NOKIA_SRL`, `ARUBA_AOSCX`, `HP_PROCURVE`, `HP_COMWARE5`, `HUAWEI_VRP`, `RUCKUS_FASTIRON`, `GENERIC`).
- **Target files:** `crates/hier_config_ir/src/platforms/cisco_nxos.rs`, `crates/hier_config_ir/src/platforms/cisco_xr.rs`, `crates/hier_config_ir/src/platforms/vyos.rs`
- **Actions:** Register codecs for every `Platform` enum variant (exhaustive `match` in `codec_for_platform(Platform)` mirroring `view_ops_for_platform`), starting with full L2/L3/ACL/BGP/OSPF extraction on NX-OS, IOS-XR, VyOS, and FortiOS and baseline hostname/interface/residual-roundtrip codecs on remaining platforms so every `Platform` supports lossless same-vendor round-trip.
- **Acceptance criteria:** Exhaustive Rust test iterates all 14 `Platform` variants verifying lossless same-vendor round-trip on every existing `tests/` platform fixture; `cargo test --locked --workspace --all-features` passes.
- **Feature flag:** none
- **Risks & mitigations:** Less common platforms (`HP_COMWARE5`, `HUAWEI_VRP`) initially have sparser neutral extraction / `ResidualConfig` guarantees 100% lossless same-vendor round-trip immediately while `RenderMode::Strict` prevents unsafe cross-vendor output.

#### Phase 13 — Documentation, Changelog, and CI Coverage Gate Ratchet (S)

- **Scope:** Document the vendor-neutral IR, topology/reachability workflows, and Batfish parity runner in `docs/`, register pages in `mkdocs.yml`, update `CHANGELOG.md`, and add new crates to CI coverage gates.
- **Target files:** `docs/user/vendor-neutral-configs.md`, `docs/user/network-analysis.md`, `mkdocs.yml`
- **Actions:** Write user and developer guides with runnable examples; add nav entries in `mkdocs.yml`; add `## [Unreleased]` entries in `CHANGELOG.md`; extend `.github/workflows/build-and-test.yml` `rust-coverage` to enforce `--fail-under-lines 90` across `hier_config_ir`, `hier_config_topology`, `hier_config_dataplane`, and `hier_config_questions`.
- **Acceptance criteria:** `uv run --no-sync mkdocs build --strict`, `uv run --no-sync ./scripts/build.py lint-and-test`, `cargo clippy --locked --all-targets --all-features -- -D warnings`, and `cargo test --locked --workspace --all-features` all exit 0.
- **Feature flag:** none
- **Risks & mitigations:** MkDocs `mkdocstrings` failing to resolve new Python symbols / ensure `hier_config/_hier_config_rust.pyi` and Python facade `__all__` exports are synchronized before `mkdocs build --strict`.

## Testing Strategy

- **Rust unit & property tests (`proptest`):**
  - `hier_config_ir`: Round-trip algebraic laws (`canonicalize_tree(tree)` -> `lower` -> `render(same_platform)` yields empty `Tree::remediation()`; `lower(render(neutral)) == neutral`; non-empty cross-vendor residual fails under `RenderMode::Strict` and surfaces exact dropped `Tree` under `RenderMode::AuditDropResidual`), plus differential parity assertions verifying `NeutralConfig` matches `hier_config_core::config_view` on every overlapping property across view-enabled platforms.
  - `hier_config_dataplane`: Differential equivalence property checking that symbolic `BddArena` `reachability` agrees 100% with concrete `TracerouteEngine` over randomly sampled `Flow` witnesses.
- **Batfish compatibility suite (`crates/hier_config_batfish_compat`):**
  - Offline smoke suite in `testdata/batfish/` executed on every `cargo test --locked --workspace --all-features` run.
  - Full upstream Batfish corpus runner (`scripts/run_batfish_parity.py`) verifying zero regressions against committed pass-count baselines per Batfish testrig category.
- **Python boundary, typing, and packaging checks:**
  - `uv run --no-sync ./scripts/build.py lint-and-test` (ruff, mypy strict, pyright strict, pylint, pytest >=95% coverage, `check-stubs`, `stubtest`, `check_stub_types.py`, `check_native_surface.py`).
  - Clean-wheel verification via `scripts/check_declared_dependencies.py` and `scripts/check_wheel_typing.py` ensuring `pydantic` stays the sole runtime dependency.
- **Native quality & performance gates:**
  - `cargo fmt --check`
  - `cargo clippy --locked --all-targets --all-features -- -D warnings`
  - `cargo llvm-cov --locked --package hier_config_core --package hier_config_ir --package hier_config_topology --package hier_config_dataplane --package hier_config_questions --fail-under-lines 90`
  - `uv run --no-sync pytest -m benchmark tests/benchmarks/test_perf_regression.py -v -s` (proving zero regression on existing `HConfig` parse/remediation/dump hot paths).
  - `uv run --no-sync mkdocs build --strict`
- **UI / browser E2E checks:** `n/a — hier_config is a Rust/Python library with no web or GUI frontend.`

## Observability

`n/a for live daemon metrics/alerts — hier_config executes in-process as an embedded Rust and Python library with no background services or network telemetry.` Instead of runtime metrics, every layer emits structured, deterministic diagnostic payloads (`ResidualReport`, `Trace` hop breadcrumbs, `DataplaneReport` convergence metadata, `AnswerTable` JSON, and `ParityReport` scoreboards) so CLI/CI callers can log, diff, and alert on unmodeled vendor commands, non-convergent routing policies, or failed reachability assertions without scraping stderr.

## Security Considerations

Per the shared baseline `security.instructions.md` (installed in `.github/instructions/` by `standardize-repo`).

- **PCI scope:** **adjacent** (flagged) for the cardholder data environment (CDE) — `hier_config` is an open-source library that stores or transmits no cardholder data itself, but operators routinely feed CDE router/firewall configurations (containing secret hashes and segmentation rules) into `hier_config` and will rely on its ACL and reachability assertions to validate network segmentation controls.
- **Security implications:**
  - **Untrusted configuration & snapshot inputs:** Device configs, `hosts/*.json`, and `layer1_topology.json` files may be malformed or adversarial, risking path traversal on snapshot directory loads, stack overflow on deeply nested configs, regex catastrophic backtracking, or memory/CPU exhaustion in BDD construction and routing fixed-point loops.
  - **Fail-open cross-vendor translation risk:** Silently dropping an unmodeled vendor ACL modifier, control-plane policing rule, or VRF constraint when rendering `Vendor A -> Neutral -> Vendor B` could generate a target configuration that opens unintended network paths.
  - **Sensitive configuration secrets:** Real device configs contain password hashes, SNMP communities, BGP MD5 keys, and VPN pre-shared keys inside modeled or residual stanzas.
- **Controls/review:**
  - **Memory safety:** Enforce `#![forbid(unsafe_code)]` in all five new pure-Rust crates; isolate audited FFI strictly inside `crates/hier_config_py`.
  - **Fail-closed defaults:** `RenderMode::Strict` is the default for `to_hconfig` / `render_tree`, rejecting cross-vendor output whenever any unmodeled residual line exists; reviewers must verify no code path drops residuals without explicit `RenderMode::AuditDropResidual` opt-in and returned `ResidualReport`.
  - **Resource & path bounds:** Reuse `MAX_TREE_DEPTH` (1,000), canonicalize and confine `BatfishSnapshotLoader` file paths inside the snapshot root (rejecting `..` and external symlinks), cap snapshot file counts/bytes, enforce `max_bdd_nodes`, `MAX_TRACEROUTE_HOPS`, and `MAX_CONTROL_PLANE_ITERATIONS`, and use `regex` (linear-time DFA) over unbounded backtracking wherever lookaround is unnecessary.
  - **Secret & supply-chain hygiene:** Wrap modeled credentials in `SecretValue` (redacted in `Debug`, `Display`, errors, and default `to_json()` unless `include_secrets = true` or vendor `Tree` emission is invoked), redact secret-bearing command patterns in `RenderError` residual summaries, keep all test fixtures on RFC 5737 / RFC 3849 documentation prefixes with synthetic keys, enforce `deny.toml` (`cargo deny check` across all 5 release targets, permissive SPDX licenses only), and add zero network calls in library or test code.

## Open Questions

Resolve each into a decision or follow-up issue before ✅ Shipped.

- [x] Which plan path and feature branch name should we use for this design document? — resolved: `docs/plans/batfish-vendor-neutral-stack.md` on branch `feat/vendor-neutral-topology`.
- [x] Which initial vendor platforms should the first bidirectional IR and Batfish parity milestones target before expanding to all 14 `hier_config` platforms? — resolved: `CISCO_IOS`, `ARISTA_EOS`, and `JUNIPER_JUNOS` first (covering IOS-like, EOS, and set-style syntax plus the deepest Batfish testrigs).
- [x] How should we stage protocol and dataplane scope across the milestones? — resolved: Milestones B–C cover connected + static L3, VRFs, L2 VLANs/LAGs, and stateless IPv4/IPv6 ACLs; Milestone D layers OSPF, BGP + route-maps/policies, NAT, and EVPN/VXLAN extensions.
- [x] How should the new Rust layers be exposed to Python consumers? — resolved: Expose thin PyO3 bindings and generated `.pyi` stubs in `hier_config` incrementally per milestone while keeping `pydantic` as the sole Python runtime dependency.
- [x] How should the Batfish test translation layer ingest and run upstream Batfish tests? — resolved: Rust snapshot + ref-test adapter in `crates/hier_config_batfish_compat` reading pinned upstream Batfish testrigs/ref-tests (on-demand/cached for full parity runs) plus a compact Apache-2.0 smoke subset in `testdata/batfish/` for offline `cargo test`.
- [x] When rendering a `NeutralConfig` that still carries vendor-specific residual commands to a different target platform, what behavior should the API provide? — resolved: Fail closed by default (`RenderMode::Strict` returning `Err` listing unmodeled residual lines), plus an explicit opt-in audit mode (`RenderMode::AuditDropResidual`) returning `(target_tree, dropped_residual_tree)` for migration gap analysis.
- [x] How should lowering handle vendor abbreviations (such as `interface Gi0/1` with mixed modeled and residual children) so `NeutralConfig` emission and `ResidualConfig.tree` merge cleanly? — resolved: Run a platform `canonicalize_tree()` pass on `Tree` before lowering so `NeutralConfig` emission and `ResidualConfig.tree` share identical canonical parent headers and round-trip with zero remediation diff against canonicalized trees.
- [x] How should `hier_config_ir` relate to `crates/hier_config_core/src/view/` (`ConfigView`)? — resolved: Keep `hier_config_core::view` untouched (do not build `hier_config_ir` on top of `ConfigView`) and enforce a differential parity test asserting `NeutralConfig` matches `ConfigView` on overlapping fields across view-enabled platforms.
- [x] Which symbolic packet-set engine strategy should Phase 7 use? — resolved: Build a compact (~400–600 LOC), zero-dependency safe-Rust `BddArena` inside `hier_config_dataplane` verified via `proptest` against concrete `TracerouteEngine`.
- [x] How should `crates/hier_config_batfish_compat` handle Batfish assertions that live in Java JUnit / `pybatfish` tests vs declarative ref-tests? — resolved: Translate Batfish's declarative `tests/` corpus (`questions/*.json` + `.ref` expected answers) directly in Rust first, paired with an offline extractor script (`scripts/extract_batfish_specs.py`) that exports curated JUnit/`pybatfish` testrig assertions into canonical JSON test specs.
- [x] How should `NeutralConfig` and `RenderError` handle secret-bearing commands (password hashes, SNMP communities, BGP MD5 keys)? — resolved: Wrap modeled credentials in a `SecretValue` type redacted in `Debug`/`Display`/errors/default JSON (emitted only on vendor `Tree` render or `include_secrets = true`), and redact known secret command patterns in `RenderError` residual summaries.

## Cross-references

- [Architecture](../dev/architecture.md) — existing v4 `Tree`, `Driver`, `ConfigView`, and PyO3 stub architecture
- [Code Style & Standards](../dev/code-style.md) — strict typing, Clippy/Ruff lint policy, and model conventions
- [Testing Conventions](../dev/testing.md) — Rust/Python coverage floors and fixture structure
- [Creating a Platform Driver](../dev/creating-drivers.md) — platform rules and `PlatformOps` / `ConfigOps` dispatch patterns
- [Config Views](../user/config-views.md) — current read-only `HConfigView` / `ConfigViewInterface` surface
- [Predicting Future Configs](../user/future-config.md) — `HConfig.future()` integration point for pre-deployment `differentialReachability`
- Workspace manifests & gates: `Cargo.toml`, `crates/hier_config_core/src/lib.rs`, `crates/hier_config_py/src/lib.rs`, `deny.toml`, `scripts/build.py`, `.github/workflows/build-and-test.yml`
