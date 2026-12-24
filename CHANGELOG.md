# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added

- **Differential analysis oracle, synthetic scenario, and docs** (`hier_config_batfish_compat`, `testdata/scenarios/native/differential_change_validation_mcdc.json`, `docs/`): wired generic `diff_tables` and `differential_reachability` support into `BatfishRefTestRunner`, added the `differential_change_validation_mcdc.json` perturbation scenario, and documented two-snapshot differential analysis, `SnapshotFork` what-if workflows, soft assertions, and the 11 new audit assertions in `docs/user/cli.md`, `docs/experimental/network-analysis.md`, and `docs/experimental/batfish-comparison.md`.
- **CLI differential queries, what-if forks, count assertions, soft audit severity, and 11 new audit assertions** (`hier_config_questions`, `hier_config_runtime`, `hier_config_cli`):
  - `hcfg query` and `hcfg audit` accept `--reference <DIR|FILE>` and `--fork <JSON|FILE>` (mutually exclusive) for CI two-snapshot differential analysis; `hcfg query` also supports `--include-unchanged`, `--exclude-one-table-keys`, `--assert-zero-results`, and `--assert-num-results <N>` (exit code `2` on non-empty diff or assertion mismatch).
  - Soft audit assertions (`severity: "soft"`): `AuditFinding::is_soft()`, `AuditReport::soft_failed_count`, `[WARN]` text output, SARIF `"level": "warning"`, and JUnit `<system-out>` warning without `<failure>` or non-zero exit.
  - 4 `pybatfish`-parity assertions (`NoDuplicateRouterIds`, `FilterHasNoUnreachableLines`, `HasRoute`, `HasNoRoute`) and 7 beyond-Batfish assertions (`ZoneSegmentation`, `NoNewExposure`, `RouteStability`, `FhrpConsistency`, `ManagementBaseline`, `MtuConsistency`, `NMinusOneResilience`).
- **What-if snapshot forks** (`hier_config_topology::SnapshotFork`, `ForkDeactivations`, `merge_snapshots`, `LoadedDataset::fork`): Batfish `fork_snapshot` parity. Deactivate or restore nodes and interfaces, drop Layer 1 links, and merge added config files (with optional overwrite) to derive an in-memory candidate dataset that every question and differential comparison accepts. Forks compose, so restoring a deactivation on a fork-of-a-fork undoes it.
- **Server reference snapshots and fork API**: `POST /api/v1/snapshots/{id}/questions` and the MCP `query_topology_and_ribs` tool accept a per-request `reference` snapshot (plus `include_unchanged` / `include_one_table_keys`) and return a `differential_*` table. New `POST /api/v1/snapshots/{id}/fork` and `DELETE /api/v1/snapshots/{id}` endpoints, matching MCP `fork_snapshot` / `delete_snapshot` tools, create sandbox-checked what-if forks and remove them; deletion requires the mutate capability. The reference is stateless per request rather than a session-wide `set_reference`; a UI reference picker is deferred.
- **Cross-snapshot filter and route-policy comparison** (`compare_route_policies_across`, `compare_peer_group_policies_across`, `SearchFiltersQuestion::execute_differential`): `compare_filters`, `search_filters`, `compare_route_policies`, and `compare_peer_group_policies` now compare the candidate snapshot against the reference when run through `dispatch_question_differential`, returning concrete witness flows or routes; `search_filters` reports `increased`/`decreased` permitted space per ACL.
- **Differential reachability and traceroute across snapshots** (`DifferentialReachabilityQuestion`, `dispatch_question_differential`): `reachability` now honors `ignore_filters`, transit-node path constraints, `invert_search`, and `max_traces`, and reports per-snapshot traces and trace counts. A new `differential_traceroute` answer traces one flow in both snapshots and reports the first divergent hop.
- **Two-snapshot (reference vs candidate) table diff for every question** (`hier_config_questions_core::diff_tables`, `hier_config_runtime::dispatch_question_differential`): Batfish-style key/value/info column roles (`AnswerColumn.role`, omitted from JSON when `value`), a `key_presence` column, `candidate_`/`reference_` value columns, optional inner join and unchanged rows, `ambiguous_key` flagging for repeated keys, and post-diff `exclusions`.
- **Experimental design notes for user-provided codecs** (`docs/experimental/roadmap/pluggable-codecs.md`): registry gaps (snapshot loading bypasses `CodecRegistry`), a curated codec SDK surface, platform-hint precedence, and ranked delivery options for third-party codecs.
- **Roadmap 2.11 — PCI DSS v4.0.1 & Purdue / `IEC 62443` Segmentation Engine (`hier_config_compliance::segmentation`, `hier_config_runtime`, `hier_config_server`, `hier_config_cli`, `hier_config_viz`, `hier_config_ui`):**
  - JSON `ZoneConduitPolicy` with zones, conduits, and selectors: `prefix`, `device`, `interface`, `vrf`, `vlan`, `description`, `fw_zone`, `host`.
  - A 27-check catalog backed by exhaustive dual-stack symbolic isolation proofs with concrete counterexamples, plus optional `N-1` failover proofs (`Req 11.4.5/11.4.6`).
  - Detection of stateless `established` / TCP-flag masquerades and stateless conduits.
  - A conduit justification, review, and TTL ledger with a vendor-rendered segmentation prune pack (`Req 1.2.7`).
  - Purdue `L0–L5` / `L3.5 IDMZ` / `L2.5 IIoT` / `cell_id` / `SIS` conduit-legality laws.
  - Three-tier PCI scope (`cde` / `connected_to` / `out_of_scope`) with the Scope-Reduction Optimizer, plus in-scope management-plane hardening.
  - HMAC-SHA256-signed evidence bundles.
  - Surfaces:
    - questions `segmentation_audit`, `segmentation_proofs`, `pci_scope`, `scope_reduction`, `segmentation_prune_pack` and the `segmentation_compliant` assertion
    - `POST /api/v1/snapshots/{id}/segmentation`
    - MCP `segmentation_audit`
    - `hcfg segmentation`
    - the 7th `compliance` topology lens with `ComplianceOverlay` / `apply_compliance_overlay`
  - The [PCI & Purdue Traceability Register](docs/experimental/verification/pci-purdue-traceability.md) records per-requirement status, confidence, blanket not-applicable ranges, and a gap register for PCI DSS v4.0.1, ISA/IEC 62443-3-3:2013, ISA/IEC 62443-3-2:2020, and the Purdue profile. It is enforced by `segmentation_traceability.rs`.
  - Synthetic scenario: `testdata/scenarios/native/pci_purdue_segmentation_mcdc.json`.
- **Wave 1 Completion (1.3 Semantic Compliance Workflows & 1.4 Safe Prune), Studio UI & Fleet Scale Polish, and Ring 1 Codec Promotions (`hier_config_ir`, `hier_config_codecs`, `hier_config_questions`, `hier_config_server`, `hier_config_ui`, `hier_config_cli`, `docs/experimental/roadmap/`):**
  - **Wave 1.3 — Semantic Compliance Workflows (`compliance.rs`, `POST /api/v1/compliance/analyze`, MCP `analyze_compliance`, `hcfg compliance`):** Implemented `SemanticCompliancePlan::analyze` Compliance Diamond (`running -> future`, `future -> intended`, `running -> post_rollback`), `ComplianceRiskTier` (`Tier 0–4`), `TagConfinementContract`, multi-vendor `SemanticRemediationReporter`, stepwise `S_0..S_k` intermediate trajectory with transient undefined-reference & deletion-window detection, and automated topological safe reordering.
  - **Wave 1.4 — Automated Dead-Config Decommissioner (`Safe Prune`, `safe_prune.rs`, `POST /api/v1/snapshots/{id}/safe-prune`, MCP `safe_prune`, `hcfg prune`):** Implemented 16-kind `StructureGraph` unused-structure discovery, shadowed ACL rule detection (`FilterLineReachabilityQuestion`), and dormant orphan VLAN/SVI detection with ephemeral candidate synthesis, exact behavioral equivalence proof (`differential_reachability == ∅`, `differential_routes == ∅`, `bgp_rib` parity + bisection fallback), and minimal `WorkflowRemediation` + rollback emission.
  - **Neutral Model ↔ Source CLI Line Provenance (`citations.rs`, `service.rs`, `explorer.rs`, `provenance_jump.ts`):** Added bounded `resolve_device_neutral_citations` across domains and named objects, `DeviceModelResponse.section_citations`, clickable `Lstart–Lend` provenance chips in the 3-Pane Explorer, and bidirectional click-to-scroll/highlight between Pane 1 (CLI) and Pane 2 (`NeutralConfig`).
  - **Studio UI & Server Scale/Memory/UX Polish:** Bounded `device_graph_summaries` LRU (`512`), capped secondary `Network` cache to `8 MiB`, propagated `--hydrated-cache-mb`, trimmed inactive datasets on switch (`memory_bounds.rs`), accelerated streaming fleet-health & assertions scans (`142 ms` / `132 ms` on 1,024 devices in debug) with unified live progress bars, added ~100-item pagination across Fleet Health, Workbench, and Assertions (eliminating dead-end truncation), surfaced global & per-interface NAC/802.1X visibility + Security cross-links, fixed nested Ring 2 `stanzas` vertical CSS wrapping, and collapsed Path Tracing (`ReachabilityStudio`) by default with auto-expand triggers.
  - **Ring 2 → Ring 1 Codec Promotions & FortiOS `ServiceObjectGroup` Reference Tracking:** Promoted vendor-neutral DNS, default gateway, NTP/timesync, management source-interface, syslog, AAA method-list, and NAC user-role/port-access commands to Ring 1 across ProCurve/IOS/AOS-CX (`ring1_procurve_mgmt_nac_promotion_mcdc.json`); wired `StructureKind::ServiceObjectGroup` references from `ZonePolicyRule` / `ApplicationGroup` in `StructureGraph` and promoted vendor-neutral FortiOS stanzas to Ring 1 (`fortios_ring1_and_service_refs_mcdc.json`).
  - **Experimental Roadmap (`Wave 2.14`):** Added [Interface Roles & Profiles](docs/experimental/roadmap/interface-roles-and-profiles.md) design covering config-native templates, external Mist/Intent/SoT sidecar overlays, structural cohort inference & Role Drift detection, `@role:<name>` specifiers, and Studio UI badges; graduated Wave `1.3` and `1.4` to the Shipped Baseline.

- Experimental roadmap design & implementation plan for Wave `1.9` Codec-Driven `SemanticTag`ging, Tagged Remediation Propagation, and Interactive Web UI Tag Explorer (`docs/experimental/roadmap/semantic-tag-explorer-and-remediation.md`, wired into `mkdocs.yml`, `docs/experimental/roadmap/index.md`, and `docs/experimental/roadmap/prioritized-master-backlog.md`).

- 8-Plan End-to-End Architecture, Soundness, Memory & Performance Overhaul (`hier_config_simd`, `hier_config_ir`, `hier_config_topology`, `hier_config_codecs`, `hier_config_dataplane`, `hier_config_questions`, `hier_config_viz`, `hier_config_server`, `hier_config_ui`, `hier_config_cli`, `hier_config_py`, `hier_config.experimental`, `docs/experimental/architecture/`):
  - **Plan #0 — 3-Layer Symbolic Dataplane Overhaul:** Added `FlowWitness { flow, meta }` 1-to-1 concrete replay parity, non-Cartesian IPv4/IPv6/FQDN object-group compilation across FDD/BDD, packed 12-byte complement-edge `FddArena` (`FddLimitError`, GC, `Dscp`/`Ttl`/`Tracked`), `Inline64` `HybridBitSet`, cached FIB-only `FactoredSnapshotIndex` (`atom_dst_mask` + `16k` atom cap + `BranchPredicateOverlay` + `reachability_many`), `BddArena` `ite` canonicalization + `quant_cache` + `replace_contiguous_prefix` + immutable `Arc<BddSeed>`, `SymbolicHeaderSchema` dynamic extension fields, symbolic NAT64/NAT46 & DSCP remarking, post-transform `VrfSummary`, and ECMP-safe `reachability_bidirectional` (`BidirectionalAccepted` vs. `PotentialAsymmetricFirewallDrop`).
  - **Plan #1 — Control-Plane Convergence & `RouteArena` Overhaul:** Added multi-hop BFD (`UDP/4784`), symmetric cross-VRF session blocking, `EpochStateDigest` oscillation cycle guard (`epoch_cycle`), `CS6` control-plane `PacketMeta`, `redistribute_isis` IR/schema, `SwissTable` `LayeredArena` + `O(1)` `PrefixArena::fork` + `RouteArenaLimits`, `DenseBitSet` + `DataplaneInterner` ordinal-indexed IGP/RIB/FIB tables, `16 B` `WinnerSlot` `BmpStore`, `CompiledPolicyStore` zero-unpack `u64` BGP policy evaluation, unified dual-stack MP-BGP + sorted `PackedVpnTable` + EVPN Type-5 loop/best-path rules, zero-clone `EpochOverlayView` + `EpochConvergenceWorkspace`, `RouteArena::fork_from_arc` dirty-cone what-if convergence, pod-normalized multi-VRF `RelativeVrfFib`, CSR `VrfFib` with lazy `OnceLock` actions, and zero-clone `PrefixTrie` overlay BDD compilation.
  - **Plan #2 — Unified `LazySnapshot` & Persistent `HCIDX001` `.hier_index`:** Added safe-Rust `#![forbid(unsafe_code)]` SIMD `BLAKE3` in `hier_config_simd`, unified `LazySnapshot` (`&self` interior `RwLock`, `256 MiB` `S3-FIFO` `SegmentedWeightCache`, `SingleflightLoader`, `FleetRoutingSkeleton` v2, `StagedNetwork` CoW forks), retired split-brain `LoadedDataset` in `hier_config_server`, added `HCIDX001` binary `.hier_index` sidecar with `BLAKE3` MAC & corrupt-sidecar auto-recovery + `O(k)` `git diff-tree` incremental reload + `POST /api/v1/snapshots/{id}/reload`, GIL-free `PyLazySnapshot` (`py.detach`) + zero-reparse `DeviceHandle.model`, and demand-driven `hier-config` CLI + `index {build,verify,inspect}`.
  - **Plan #3 — Pure-Rust Minesweeper Symbolic Route-Policy Engine:** Consolidated concrete BGP route-policy evaluation into `hier_config_ir::routing`, split `minesweeper/` into 6 submodules with sparse 2D `(AddrInterval × LenMask)` prefix/next-hop basis, `Uint32AffineTransform` (`med_plus_igp`), unlimited `BddArena` community atoms (RFC 1997/8092 + regex DFA + `SymbolicCommState`), pure-Rust AS-path Thompson NFA → lazy `AsPathDfa` shortest-witness product-DFA BFS solver, DAG-merged `TransferSummary` + `EffectivePeerPolicy` + strict concrete replay gate (`witness_mismatch_count == 0`), fleet `PolicyTransferCache`, exhaustive IPv4+IPv6 `TransferBddValidationQuestion`, and lossless REST/MCP/PyO3 constraint parity.
  - **Plan #4 — Unified Traceroute Engine:** Unified native IP, MPLS (`Pipe`/`Uniform` TTL, ECMP, OSPF Prefix-SIDs, static LSPs, explicit SR-TE, ODN, BSID, SRLG TI-LFA), SRv6 (`H.Encaps.Red`/`SRH` MTU, `End.DX4/DX6`, `UB6Encaps`), VXLAN, and GRE/IPsec into a single `PacketEnvelope` state machine with branch-isolated `SessionCheckpoint`, arena-backed `TraceDag` (`DEFAULT_MAX_TRACE_BRANCHES = 256`), failure-aware zero-clone `trace_multicast_with_options`, `DataplaneInterner` `u32` ordinals (`CompactVisitKey`, `CompiledFailureMask`, `CompiledUrpf`), cached `ZonePolicyIndex`, `Dataplane::lookup_lpm_route_provenance`, single-pass Studio trace mode, and `docs/experimental/architecture/traceroute-engine-architecture.md`.
  - **Plan #5 — Codec Pipeline & `CatalogMap<V>` Policy Deduplication:** Fixed Junos `deactivate` operational state & round-trip, NX-OS IS-IS `ConsumedNodes`+emit, lossless multi-DSCP/IPv6-objgrp/Junos-TTL ACL round-trips, `LoweringMode::ForwardingOnly` + `retain_residual`, single-pass `TreeSectionIndex`, Junos borrowing `Cow` tokenizer + `DeactivationTrie` + linear-time `O(|P|*|T|)` `wildcard_match_linear` + bounded `OnceLock` regex cache, exhaustive `translate_device` + `StructureGraph` strict gate, `CatalogMap<V>` migration across all 9 `PolicyCatalog`/`SecurityConfig` maps with non-materializing `shrink_unshared` + complete 128-bit `Fnv1a128` hashers + zero-alloc `SnapshotAclCache` + `Arc::ptr_eq` `SemanticDiff`, `ExtendedCodecAdapter` `RenderMode::Strict` (`UnmodeledVendorResiduals`), and `detect_platform_best_fit_with_device`.
  - **Plan #6 — Topology Synthesis, Lens Fidelity, Sweep-Line Layout & Canvas Stability:** Fixed L2 native-VLAN mismatch, 802.1ad QinQ, MLAG-aware STP/MSTP, IEEE 802.1t path costs, multi-VLAN CSR, L3 SVI oper-up gate, link-scoped `fe80::/64`, RFC 5549/unnumbered, FHRP tracked decrements & `ActiveGateway`, compact `u32` topology CSR + sandboxed `raw_non_comment_lines` + sound `try_apply_topology_delta`, semantic lens fidelity (`L2Stp`, `VrfEvpnMulticast`, `SecurityNat`, `L3Routing`) + first-class `LeafFan` compression + `u16` `group_rank` + `O(1)` `AnchorIndex`, `O((E+C) log E)` sweep-line crossing counter + incremental 2-opt + spatial-grid SVG obstacle/pill routing, two-stage `LensGraphCore` server cache + scoped sidecar pruning + 128-bit full-param HTTP `ETag`/`304`, warm-start `layout_anchors`/`pinned_nodes`, SSR CoI export URLs, and unified `Flatbush` `<canvas>` pinning/outlier hulls.
  - **Plan #7 — Question Engine & Multi-Assertion DAG Batch Planner:** Fixed overlay loop/multipath pruners, `HeaderConstraint` `dscps`/`ttl_range`/`tracked`, filter FQDN/IPv6/zone parity, SNMP default redaction, bounded specifiers, `AdjacencyObstructions` unification + strict REST/MCP/PyO3 enum parity, `CitationIndex` cache + RFC 4271/post-DNAT attribution + Packed-RIB `LpmRoutes`/`DifferentialRoutes`, schema-backed `AnswerTable` + zero-materialization `Assertion::evaluate` (`MAX_FAILING_ROWS = 256`), compiled zero-alloc `NeutralPathPlan` + 64-device streaming `neutral_query`, sound audit semantics (`BidirectionalReachability`, NFV `WaypointRequired`, cone-scoped `EpistemicVerdict`), `SnapshotQueryIndex` + `AssertionExecutionPlan` multi-assertion DAG batch planner, bounded lazy cone assertion orchestration in `hier_config_server`, and `docs/experimental/architecture/question-engine-and-batch-planner.md`.

- Reachability Studio, Multi-Epoch 4-Stage Convergence, Uncapped Transit-Cone Server/MCP, Multi-Vendor PBR/FBF, Flagship Tri-Archetype Behavioral Reference Topology & 3-Stage Coverage Governance (`hier_config_ir`, `hier_config_codecs`, `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions`, `hier_config_viz`, `hier_config_server`, `hier_config_ui`, `scripts/check_scenario_coverage.py`, `docs/experimental/`):
  - **Multi-Epoch 4-Stage Control-Plane, Tunnel & Overlay Convergence:** Added hardware-faithful control-plane packet verification and bounded multi-epoch convergence (`Stages 0..=3`, `Epoch 1..=8`) bringing up `fvrf` GRE, IPsec/VTI/DMVPN, SD-WAN, and VXLAN tunnels over both IGP and BGP FIBs, rejecting recursive tunnel loops (`TunnelRecursiveRoutingLoop`), gating inside-tunnel OSPFv2/v3, EIGRP, sham-links, BGP, PIM, and BFD (`BlockedByParentTunnelDown`), enforcing MPLS label-stack continuity (`MplsLspBroken`), transit P-router L3-ACL bypass (`MplsBypassedL3Acl`), and encap-aware MTU (`MtuExceeded`), distinguishing `StatefulSessionPermitted` vs. `AsymmetricFirewallDrop`, and summarizing 336-bit symbolic BDDs into disjoint header cubes (`summarize_header_space`).
  - **Multi-Vendor Policy-Based Routing (PBR) & Filter-Based Forwarding (FBF):** Extended `PbrEntry` with `PbrNextHop` (`track_id`, `vrf`), `bypass` (`deny` fallback to FIB), `match_acls`, `match_prefix_lists`, inline L3/L4/DSCP/packet-length matchers, `default_next_hop`, `set_interface`, and `ipv6_pbr_policy` across Cisco IOS, Arista EOS, Cisco NX-OS, Cisco IOS-XR, Juniper Junos FBF, Palo Alto PAN-OS PBF, and Linux `ip [-6] rule`, plus `PbrPoliciesQuestion` (`pbr_policies`).
  - **Uncapped Fleet Scale, Unified Reachability REST API, Root-Cause Assertions & MCP Tools:** Removed all 60-device and 16-device server caps (`FleetRoutingSkeleton` multi-hop transit-cone hydration + 128-device streaming site-cohort assertion batching), added `POST /api/v1/snapshots/{id}/reachability/resolve-endpoint` and `POST /api/v1/snapshots/{id}/reachability/analyze`, attached structured `AssertionFailureDiagnosis` root-cause attribution to failing assertions and audit findings, and exposed 5 reachability MCP tools (`resolve_network_endpoint`, `trace_packet_bidirectional`, `verify_bgp_session_reachability`, `verify_reachability_symbolic`, `diff_reachability_whatif`).
  - **Reachability Studio UI (`hier_config_ui`):** Added the 4-mode Smart Intent Bar (`Concrete Trace`, `Symbolic Proof`, `Failure / What-If`, `BGP Session`) with live endpoint auto-resolution pills and VRF ambiguity prompts, forward (solid) + stateful reverse (dashed) Canvas2D/SVG overlays, 6-field `HopDecisionCard` packet-diff ledger with clickable rule provenance, Symbolic Cohort Matrix + 336-bit Header-Cube Explorer, and 1-click Save-as-Assertion JSON export.
  - **Flagship Behavioral Reference Topology & 3-Stage Coverage Governance:** Added first-class `"platform": "NEUTRAL"` structured `NeutralConfig` scenario support (`testdata/scenarios/behavioral/tri_domain_reference_network.json`: ~38 nodes across Enterprise Campus/Zero-Trust/DMVPN/SD-WAN, SP MPLS/SR-MPLS/SRv6/NAT64, and Hyperscaler RFC 7938 Clos/EVPN/AWS/Azure/GCP with 309 named checks, 11 `audit_suite` assertions, and 4 perturbations), 1-to-1 symbolic BDD ↔ `TracerouteEngine` equivalence and 500-device `< 500 ms` lazy transit-cone tests (`tests/behavioral_scenarios.rs`), and 3-stage CI coverage enforcement (`--mode behavioral`, `--mode pure`, `--mode combined` across 5 → 6 → 10 Rust crates).
- Studio UI Modernization — Zero-Leptos `SafeHtml` SSR, Bun Strict TypeScript + Preact Workspace, `Flatbush` Canvas2D Engine & Multipath Path Visualization (`hier_config_ui`, `hier_config_server`, `scripts/build.py`, `docs/experimental/service-ui-and-mcp.md`):
  - **Zero-Leptos `SafeHtml` SSR & `quick-xml` HTML5 Validator:** Removed `leptos`, `leptos_axum`, dead `csr` feature, and `/api/fn/{*fn_name}` from `hier_config_ui`; added compile-time XSS-safe `SafeHtml` (`html.rs`), split `views.rs` into modular `views/{mod,shell,topology,explorer,workbench,health,assertions,structured}.rs`, and added strict `quick-xml` HTML5 structural well-formedness & unique-`id` SSR validation in `tests/ui_ssr.rs`.
  - **Bun + Strict TypeScript + Preact Workspace & Rust→TS Codegen:** Added `crates/hier_config_ui/web/` (`strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`), `export_openapi` codegen (`src/generated/api.d.ts` from `utoipa` OpenAPI + `src/generated/neutral_config.d.ts` from `schemas/neutral_config.v1.schema.json`), embedded `assets/dist/{studio.js,studio.css}` checked into Git for offline/no-Bun `cargo build --locked`, and `scripts/build.py ui-build` / `ui-check` commands.
  - **`GraphBuffer` TypedArray + `Flatbush` Canvas2D & Virtualized Fleet Views:** Added Structure-of-Arrays `GraphBuffer` (`Float32Array`/`Uint32Array`/`Uint16Array`/`Uint8Array`) with `flatbush` static 2D R-tree viewport culling and hit-testing, `@tanstack/virtual-core` `VirtualTable`, `@leeoniya/ufuzzy` `CommandPalette`, `@preact/signals` with 20-entry LRU cache + `<script id="studio-graph-data">` DOM detachment, and a recursive `neutral_config.v1.schema.json` completeness test covering all 10 `NeutralConfig` domains and secret redaction.
  - **5-Tuple Multipath Traffic Path Visualization:** Upgraded the Topology trace form to full 5-tuple + VRF (`protocol`, `dst_port`, `vrf`) and added `buildMultipathDag` + Canvas2D/SVG multipath rendering with per-disposition styling, ECMP split badges, folded-cohort hop anchoring, `HopDecisionCard`, and "Isolate Path" cohort filtering.
- `NeutralConfig` & `DeviceConfig` v4 Graduation (`hier_config_ir`, `hier_config_codecs`, `hier_config_dataplane`, `hier_config_questions`, `hier_config_py`, `hier_config.experimental`, `scripts/generate_neutral_schema.py`):
  - **Map-Key Auto-Hydration (`KeyedEntity<K>`):** Added `KeyedEntity<K>`, `deserialize_keyed_btree_map`, `deserialize_keyed_catalog_map`, `NeutralConfig::from_json()`, and `NeutralConfig::hydrate_map_keys()` so keyed Ring 1 map entries automatically populate omitted inner `name`/`id`/`vni` fields from their outer map key while rejecting explicit key mismatches.
  - **Tri-State BGP `enabled` & Canonical Policy Naming:** Converted `BgpNeighbor.enabled`, `BgpPeerGroup.enabled`, and `BgpInterfaceNeighbor.enabled` to `Option<bool>` (with `is_enabled()` and `overlay.enabled.or(base.enabled)` merge semantics) and standardized `import_policy`/`export_policy` across `BgpAfPeerSettings`, `BgpIpv6Neighbor`, `MvpnBgpNeighbor`, and `MbgpNeighbor` with `#[serde(alias = "route_policy_in" / "route_policy_out")]`.
  - **Ring 1 `QosPolicyMap`, Codecs & `StructureGraph`:** Added `QosPolicyMap` and `QosPolicyClass` under `ServiceConfig.qos_policy_maps`, `StructureKind::QosPolicyMap` definition/reference tracking, and bidirectional `policy-map` lowering/emission across Cisco IOS, Arista EOS, Cisco NX-OS, and Cisco IOS-XR (`qos_codecs.rs`), plus declarative scenario `testdata/scenarios/native/neutral_v4_key_hydration_qos_and_validation.json`.
  - **Production `validate()` Refinements:** Added shutdown subnet overlap warning downgrade (`overlapping_subnet_shutdown`), suspended VLAN assignment warnings (`suspended_vlan_assigned`), LAG member L3 IP errors (`lag_member_has_l3_address`) and MTU mismatch warnings (`lag_member_mtu_mismatch`), and MPLS SRGB/SRLB bounds/overlap errors (`invalid_mpls_label_block`, `overlapping_srgb_srlb`).
  - **Deep O(1) PyO3 Views, Python Tombstones & `DeviceConfig` Parity:** Added `VlanView`/`VlansView`, `AclView`/`AclsView`, `RoutePolicyView`/`RoutePoliciesView`, `PrefixListView`/`PrefixListsView`, `QosPolicyMapView`/`QosPolicyMapsView`, Python tombstone/override kwargs (`remove_interfaces`, `remove_vrfs`, `remove_vlans`, `remove_bgp_neighbors`, `bool_overrides`) on `NeutralConfig.merge()`/`with_patch()` and `DeviceConfig.with_patch()`, and `DeviceConfig.validate()` + all 10 lazy domain getters.
- `NeutralConfig` & `DeviceConfig` v3 Stabilization (`hier_config_ir`, `hier_config_codecs`, `hier_config_dataplane`, `hier_config_py`, `hier_config.experimental`, `scripts/generate_neutral_schema.py`):
  - **Strict `#[serde(deny_unknown_fields)]` & Cross-Field Semantic Validator (`validate.rs`):** Annotated all Ring 1 `NeutralConfig` structs with `#[serde(deny_unknown_fields)]` (keeping `NeutralConfig.custom` open) and implemented `NeutralConfig::validate() -> Vec<IrDiagnostic>` (`DiagnosticSeverity::{Error, Warning}`) checking VLAN bounds (`1..=4094`), DSCP bounds (`0..=63`), L2/L3 switchport conflicts, `bundle_id` integrity, circular `unnumbered_donor` chains, overlapping per-VRF subnets, BGP neighbor `remote_as`, OSPF `stub`+`nssa` conflicts, and `StructureGraph` undefined references.
  - **Second-Order Deep `merge()`, Tombstones & Boolean Overrides (`merge.rs`):** Deep-merged `BgpNeighbor`, `BgpPeerGroup`, `BgpInterfaceNeighbor`, `BgpIpv6UnicastConfig`, and `OspfArea` sub-entities; added `MergeOptions` tombstones (`remove_interfaces`, `remove_vrfs`, `remove_vlans`, `remove_bgp_neighbors`) and explicit path-keyed `bool_overrides` while preserving algebraic identity/associativity and struct-size budgets.
  - **MP-BGP Per-AF Peer Symmetry (`BgpAfPeerSettings`):** Unified IPv4/IPv6 per-AF peer settings across `BgpNeighbor`, `BgpPeerGroup`, and `BgpIpv6Neighbor` via `.af_settings()`, added lossless `allowas-in`/`as-override`/`maximum-prefix` IPv6 unicast codecs across Cisco IOS, Arista EOS, Cisco NX-OS, Cisco IOS-XR, and Juniper Junos, and wired eBGP `as_override` AS-path rewriting into `hier_config_dataplane`.
  - **Zero-Dependency AST Schema & `TypedDict` Codegen (`scripts/generate_neutral_schema.py`):** Generated `schemas/neutral_config.v1.schema.json` (251 `$defs`, 100% `additionalProperties: false` except `custom`, embedded via `include_str!` in `json_schema.rs`) and `hier_config/experimental/_neutral_typed_dicts.py` directly from `crates/hier_config_ir/src/*.rs`, enforced via `./scripts/build.py check-neutral-schema`.
  - **10/10 O(1) Lazy Frozen PyO3 Domain Views & Ergonomic Patching:** Added `PolicyView`, `SwitchingView`, `SecurityView`, `OverlaysView`, `ServicesView`, and `ManagementView`, non-panicking `.get(self.index)` (`PyIndexError`) in `BgpProcessView`/`OspfProcessView`, `NeutralConfig.with_patch()`, `NeutralConfig.validate()`, `DeviceConfig.with_neutral()`, and declarative scenario `testdata/scenarios/native/neutral_v3_merge_validate_and_strict_schema.json`.
- Pure-Rust Verification Service, Interactive Leptos Studio UI, Visualization IR, MCP Surface & Dataset Loaders (`hier_config_viz`, `hier_config_server`, `hier_config_ui`, `SECURITY.md`, `docs/experimental/service-ui-and-mcp.md`):
  - **`hier_config_viz`:** Pure-Rust, zero-web-dependency `VisualGraph` scene IR with 6 semantic lenses (`l1_interfaces`, `l2_stp`, `l3_routing`, `vrf_evpn_multicast`, `security_nat`, `epistemic_trust`), Bonsai symmetry folding (`×N` cohorts + snowflake pop-out), Cone-of-Influence subgraph pruning, and deterministic Mermaid, Graphviz DOT, and standalone SVG exporters.
  - **`hier_config_server`:** Single-port Axum REST / OpenAPI 3.1 (`utoipa`) / SSE (`ModelEvent` broadcast) / SARIF v2.1.0 server and opt-in MCP surface (`POST /mcp` Streamable HTTP + `hier-config-server mcp-stdio` for local IDEs) over a transport-agnostic `ApplicationService`, `SnapshotRegistry` (named `Arc<Network>` + TTL-evicted ephemeral `StagedNetwork` overlays + monotonic `revision`), pluggable auth (`none`, `proxy-headers`, `bearer-token`), `--read-only`, loopback bind guard, canonicalized path sandboxing, `SecretValue` + CLI credential redaction, and structured `tracing` audit logs.
  - **First-Class Dataset Loaders (`datasets.rs`):** Added standard snapshot directory loading, `--examples-dir` discovery/on-demand loading (`example:<dir>`, supporting mixed vendor CLI + `NeutralConfig` JSON files and `layer1_topology.json`), and `--scenarios-dir` / `--scenario` declarative `schema_version: 1` JSON scenario loading (`scenario:<stem>`, supporting `devices`, `layer1_edges`, `hosts`, AWS/Azure/GCP `cloud`, Panorama/FortiManager `firewall_manager`, and exposing scenario `checks` as preset workbench queries).
  - **`hier_config_ui`:** Leptos 0.8 SSR Studio UI (`hier-config-ui` binary) mounted at `/` on the same Axum router and auth boundary with Dataset Switcher, 3-Pane Provenance Explorer (10-domain `NeutralConfig` + Ring 2 + redacted CLI + `ResidualConfig` + cross-vendor `translate_to()` preview), Schema-Driven Question Workbench (preset scenario queries, CSV export, Copy as Rust), Interactive `VisualGraph` Topology Canvas + guarded What-If Sandbox, and Fleet Health Dashboard.
- Showcase examples (Python & Rust), Policy-as-JSON `serde` support, and Use Cases & Cookbook documentation (`hier_config_questions`, `hier_config_codecs`, `examples/`, `docs/experimental/use-cases.md`):
  - **Policy-as-JSON Audit Serde (`audit.rs`, `questions.rs`):** Added ergonomic `Serialize`/`Deserialize` support for `NetworkAuditSuite`, `NetworkAssertion`, and `HeaderConstraint` (with CIDR prefix strings, flexible single/pair/range port syntax, `#[serde(default)]` optional fields, and `NetworkAuditSuite::from_json()`/`to_json()`).
  - **Python Showcase Examples (`07_`–`10_`):** Added runnable scenarios for pure model-to-config generation with `SecretValue` redaction (`07_model_to_config_generation`), cross-vendor conversion with closed-loop dataplane equivalence proofs (`08_cross_vendor_conversion`), brownfield load-modify-strict-render-remediate patching (`09_load_modify_render_remediate`), and hybrid JSON/YAML model + stdlib `string.Template` validation (`10_model_template_hybrid`).
  - **Rust Showcase Examples & Cookbook:** Added `crates/hier_config_codecs/examples/ir_builder_and_mutate.rs`, `crates/hier_config_questions/examples/policy_json_audit.rs` (+ 26-rule `fleet_policy.json`), `docs/experimental/use-cases.md` (wired into `mkdocs.yml`), and updated `examples/README.md`.
- `NeutralConfig` & `DeviceConfig` v1 Architecture (`hier_config_ir`, `hier_config_topology`, `hier_config_codecs`, `hier_config_dataplane`, `hier_config_questions`, `hier_config_py`, `hier_config.experimental`):
  - **10-Domain `NeutralConfig`, Compact `InterfaceConfig`, & 3-Ring `DeviceConfig`:** Grouped `NeutralConfig` (`<= 256 B`) into 10 domains (`system`, `vrfs`, `interfaces`, `routing`, `policy`, `switching`, `security`, `overlays`, `services`, `management`, plus `custom`), split `InterfaceConfig` (`<= 128 B`) into cold-boxed `l2`/`l3`/`security`/`protocols`/`tunnel` sub-structs, separated Ring 1/2/3 onto `DeviceConfig` (`<= 336 B`), and extended `FleetPolicyStore` with `Arc<PolicyCatalog>` and `Arc<ManagementConfig>` interning.
  - **Derived `StructureGraph` & Per-Statement `TermFlow`:** Added `StructureGraph::from_model` / `from_device` for programmatic & parsed structure hygiene (`UndefinedReferencesQuestion` / `UnusedStructuresQuestion`), gated `SourceProvenance` behind `LoweringOptions::retain_provenance`, and replaced device-global `policy_vendor_semantics` with explicit per-statement `TermFlow` (`Terminate`, `NextTerm`, `NextPolicy`).
  - **AVD-Style `merge()`, `semantic_diff()`, & Draft 2020-12 JSON Schema:** Added `NeutralConfig::merge` / `merge_with_opts` (with `Arc::ptr_eq` fast paths and `ListMergePolicy`), `NeutralConfig::semantic_diff` (secret-redacted by default), and checked-in `schemas/neutral_config.v1.schema.json` with a byte-for-byte drift gate test.
  - **Open `CodecRegistry` & Zero-Pydantic Python Surface:** Unified all 14 built-in + 12 extended codecs under `CodecRegistry` (`PlatformId`, `CodecCapabilities`, `NeutralCodec`, `register_neutral_codec`), exposed frozen `NeutralConfig`, `DeviceConfig`, `SemanticDiff`, and `SemanticDiffEntry` with Rust-native `serde` `from_dict()` validation, stdlib `TypedDict` schemas, `testdata/scenarios/native/neutral_intent_merge_and_diff.json`, and `examples/06_multi_vendor_intent_fabric/run.py`.
- Rich IP, MPLS & BGP Multicast modeling, dataplane replication, and verification stack (`hier_config_ir`, `hier_config_codecs`, `hier_config_dataplane`, `hier_config_questions`, `hier_config_py`, `hier_config.experimental`):
  - **IR & Multi-Vendor Codecs (`multicast.rs`, `multicast_codecs.rs`):** Added boxed `Option<Box<MulticastConfig>>` on `RoutingConfig` (`0 B` added to `NeutralConfig` / `InterfaceConfig`), wrapping all MSDP/PIM/BGP auth secrets in `SecretValue` and tracking `StructureRef`s; zero-residual bidirectional codecs across Cisco IOS/IOS-XE, IOS-XR, NX-OS, Arista EOS, Juniper Junos, Nokia SR Linux, Nokia SR-OS, Aruba AOS-CX, Huawei VRP, HP Comware5, VyOS, and FRR/Cumulus covering PIM-SM/SSM/Bidir/DM, IGMPv1/v2/v3 & MLDv1/v2 + SSM-Map + L2 snooping, Static/BSR/Auto-RP/IPv6 Embedded-RP/Anycast-RP, MSDP, SAFI 2 MBGP, SAFI 5 NG-MVPN, Draft-Rosen GRE MDT, mLDP/MoFRR, RSVP-TE P2MP, SR Tree-SID, BIER, and EVPN SMET/OISM.
  - **Native, BGP MVPN/EVPN & MPLS/BIER Dataplane (`hier_config_dataplane::multicast`, `mpls/{multicast,bier}.rs`):** Implemented recursive & extranet (`NextVrf`) multi-table RPF resolver (`Unicast`, policy-filtered `MBGP SAFI 2`, `StaticMroute`, passive-PIM guard, RFC 7761 ECMP hashing), RFC 5059 IPv4/IPv6 BSR hash & priority election, Cisco Auto-RP mapping-agent election, RFC 3956 IPv6 Embedded-RP, Anycast-RP + RFC 3618 MSDP SA propagation (`sa-filter`, mesh-group split-horizon, §10.1.2 Peer-RPF), asymmetric `(*,G)` RPT + PIM-Register encap/decap vs. `(S,G)` SPT `MFIB` (`SptThreshold`, `PIM-Bidir` DF election, `IGMP SSM-Map`, L2 snooping), hop-by-hop `1-to-N` `trace_multicast()` `ReplicationDag` traversing transit MPLS `MLFIB` (`mLDP` + `MoFRR` live-live primary/backup streams, `RSVP-TE P2MP` CSPF + affinities + FRR, `SR Tree-SID`) and stateless `BIER` (`RFC 8279`/`8556` multi-SI `BIFT` `F-BM` bitmask clearing across `BSL 64/128/256`), full RFC 6513/6514 BGP NG-MVPN Types 1–7 (`UMH` VRF-RIB election, RR `retain route-target all` validation, `I-PMSI -> S-PMSI` policy/ACL/`max_tunnels` switchover & Type-4 Leaf A-D), and EVPN Type-6 SMET + RFC 9572/9625 OISM `SBD` inter-subnet VXLAN routing.
  - **Questions, `LazySnapshot` CoI, PyO3 Stubs & Declarative v1 MC/DC Scenarios (`multicast_questions.rs`):** Added `MulticastTreeQuestion` (`phase="rpt"|"spt"|"both"`), `MulticastRpfAuditQuestion`, `MulticastRpStatusQuestion`, `MvpnPmsiStatusQuestion`, and `EvpnMulticastSmetQuestion` across Rust `Network.multicast`, `LazySnapshot` (connected-component multicast Cone-of-Influence with `eager == lazy` parity), PyO3, Python `Network.multicast`, and `testdata/scenarios/native/{multicast_pim_mvpn_mldp_bier_mcdc,multicast_audit_complete_protocols_mcdc}.json` (`schema_version: 1`).
- Re-baselined CI-enforced Rust scenario-only line coverage floors (`scripts/check_scenario_coverage.py`, `.github/workflows/build-and-test.yml`, `scripts/build.py`) after MPLS/CSPF/TI-LFA, SRv6, and Management-Plane & Cross-Vendor Translation additions, enforcing both aggregate and per-crate floors: **`80.5%`** pure declarative JSON across the 6 network-modeling crates (`81.31%` measured: `cloud` `92.19%` / `91.5%`, `codecs` `83.78%` / `83.0%`, `dataplane` `80.49%` / `79.5%`, `ir` `73.45%` / `72.5%`, `questions` `75.95%` / `75.0%`, `topology` `80.66%` / `80.0%`) and **`84.0%`** combined across all 8 production Rust crates (`84.83%` measured, with per-crate floors across all 8 crates).
- Three-Ring Management-Plane IR, 14-platform full-box codecs (`>= 95%` modeled-line golden corpus), and deterministic Cross-Vendor Translation Engine (`hier_config_ir`, `hier_config_codecs`, `hier_config_questions`, `hier_config_py`, `hier_config.experimental`):
  - **Three-Ring IR (`management.rs`, `vendor_ext.rs`, `codec.rs`):** Added `Option<Arc<ManagementConfig>>` (Ring 1b: identity/banners, NTP, DNS, AAA/TACACS+/RADIUS/local users, SSH/VTY, gNMI/NETCONF/RESTCONF/HTTP/HTTPS APIs, syslog, SNMPv2c/v3 USM, NetFlow/IPFIX/sFlow, streaming telemetry, CoPP — all secrets wrapped in `SecretValue`), `Option<Box<VendorExtension>>` (Ring 2: all 14 built-in `Platform` variants with `VendorExtDisposition` classification and `telemetry_agent_postures()`), and `LoweringMode::ForwardingOnly` for zero-overhead forwarding-only queries.
  - **14-Platform Codecs & Golden Corpus (`management_codecs.rs`, `vendor_ext_codecs.rs`, `testdata/golden_full_box/`):** Implemented bidirectional lossless Ring 1b & Ring 2 lowering/emission across all 14 built-in platforms with `StructureRef` tracking (redacted `line_text`) and a 14-platform full-box golden corpus enforcing `>= 95%` modeled-line coverage and zero remediation diff.
  - **Cross-Vendor Translation & Verification Questions (`translate.rs`, `management_questions.rs`, `site_symmetry.rs`):** Implemented `MigrationSpec` + `translate_device()` with deterministic interface/VRF rewriting, fail-closed `RenderMode::Strict` security checks on unmapped management ACLs/VRFs and `ManualHardwareReview` Ring 2 directives, `TranslationReport` auditing, closed-loop dataplane equivalence proofs (`cross_vendor_translation.rs`), `ManagementPostureQuestion`, `TelemetryAndFlowQuestion`, `VendorExtensionsQuestion`, `SiteSymmetryQuestion` management/hardware snowflake detection, `NeutralConfig.translate_to(...)` and `Network.hygiene.*` Python bindings, and `testdata/scenarios/native/management_and_translation_mcdc.json` (`schema_version: 1`).
- Full SRv6 (RFC 8986 / RFC 8754 / RFC 9800 uSID `NEXT-C-SID` / RFC 9252 / RFC 9352 / RFC 9855 TI-LFA) modeling, dataplane forwarding, and verification stack (`hier_config_ir`, `hier_config_codecs`, `hier_config_dataplane`, `hier_config_questions`, `hier_config_py`, `hier_config.experimental`):
  - **IR & Multi-Vendor Codecs (`srv6.rs`, `srv6_codecs.rs`):** Added boxed `Srv6Config` (`Srv6SidFormat` `F3216`/`F3232`/`Full128`, `Srv6Behavior`, `Srv6Locator`, `Srv6StaticSid`, `Srv6TePolicy`, `Srv6OdnTemplate`, `Srv6BgpAllocMode`); zero-residual IOS-XR lowering & lossless round-trip (`segment-routing srv6`, IS-IS `segment-routing srv6 locator`, BGP VRF `alloc mode per-vrf`, SRv6 TE policies), plus Arista EOS, Juniper Junos, Nokia SR-OS, and FRR SRv6 locator lowering.
  - **uSID Dataplane, BGP L3VPN, SR-TE & TI-LFA (`hier_config_dataplane::srv6`, `traceroute.rs`):** Implemented bit-exact RFC 9800 `F3216`/`F3232` uSID carrier packing (`pack_usid_carriers`) & SHIFT-AND-LOOKUP (`shift_usid_da`), `Srv6LocalSidTable` (`uN`/`End`, `uA`/`End.X`, `uDT46`/`End.DT46`), RFC 9252 BGP L3VPN `H.Encaps.Red` headend steering, CSPF-backed SRv6 SR-TE policies, RFC 9855 SRv6 TI-LFA with frozen pre-convergence loop-freedom verification, and `TracerouteEngine::trace_srv6`.
  - **Questions, Declarative v1 Scenario & Python/Rust API (`srv6_questions.rs`):** Added `Srv6LocatorsQuestion`, `Srv6SidTableQuestion`, `Srv6TePoliciesQuestion`, and `Srv6TiLfaBackupsQuestion` across Rust `Network.routing`, PyO3 `LazySnapshot`, Python `Network.routing`, and `testdata/scenarios/native/srv6_usid_flexalgo_l3vpn_tilfa_mcdc.json` (`schema_version: 1`).
- Full MPLS label-stack forwarding, Traffic Engineering CSPF, RFC 9350 Flex-Algorithm, and RFC 9855 TI-LFA fast-reroute engine (`#10136`, `#9991`; `hier_config_ir`, `hier_config_codecs`, `hier_config_dataplane`, `hier_config_questions`, `hier_config_py`, `hier_config.experimental`):
  - **IR & Multi-Vendor Codecs (`mpls.rs`, `mpls_codecs.rs`):** Added vendor-neutral `MplsConfig`, `MplsInterfaceConfig`, `LabelBlock`, `LdpConfig`, `RsvpTeTunnel`, `ExplicitPath`, `SrTePolicy`, `SrOdnTemplate`, `TiLfaConfig`, and `SrPrefixSid` flags (`explicit_null`, `no_php`, `n_flag_clear`, `strict_spf`); zero-residual IOS-XR lowering & lossless round-trip (`segment-routing`, `traffic-eng`, `on-demand color`, `performance-measurement`, `srlg`, `mpls ldp`, `mpls traffic-eng`, `rsvp`, `explicit-path`, `interface tunnel-te`, IS-IS/OSPF SR-MPLS & TI-LFA tiebreakers), plus IOS/IOS-XE, Arista EOS, and Juniper Junos MPLS/SR/RSVP/LDP lowering.
  - **TED, CSPF, Flex-Algo, LDP, SR-MPLS, RSVP-TE/SR-TE & RFC 9855 TI-LFA (`hier_config_dataplane::mpls`):** Implemented `TrafficEngineeringDb` + `solve_cspf` (IGP/TE/delay/hop-count metrics, affinities, RSVP priority `0..=7` bandwidth preemption, strict/loose ERO, SRLG disjointness), RFC 9350 `FlexAlgoTables` (FAD priority+SystemID election & delay pruning), LDP + blackhole detection, SR-MPLS with RFC 8660 heterogeneous next-hop SRGBs & PHP/`explicit-null`/`no-php`, RSVP-TE & SR-TE/ODN Binding-SID compilation, full RFC 9855 TI-LFA (`SrlgDisjoint -> NodeProtecting -> LinkProtecting` fallback, ECMP-safe $P$/$Q$-space DAGs, recursive multi-SID repair stacks, MSD checks, and frozen pre-convergence loop-freedom verification), and MPLS label-stack + FRR cutover tracing (`TracerouteEngine::trace_mpls`).
  - **Questions, Resiliency SLO & Python/Rust API (`mpls_questions.rs`, `isis.rs`, `resiliency_security.rs`):** Added `MplsLfibQuestion`, `TiLfaBackupsQuestion`, `MplsTeTunnelsQuestion`, and `IsisProcessConfigQuestion` across Rust `Network.routing`, PyO3 `LazySnapshot`, Python `Network.routing`, and declarative `schema_version: 1` scenarios (`testdata/scenarios/native/mpls_sr_cspf_tilfa_mcdc.json`); integrated `20 ms` TI-LFA local-repair overhead into `RecoverySloPolicy`.
  - **Dev Build Performance (`Cargo.toml`):** Enabled `debug = "line-tables-only"`, `split-debuginfo = "unpacked"`, and `[profile.dev-release]` for faster incremental Rust development builds.
- Unified declarative scenario schema on `schema_version: 1`, added [`batfish/lab-validation`](https://github.com/batfish/lab-validation) hardware & cloud lab converter (`scripts/convert_lab_validation.py`, `tests/unit/test_convert_lab_validation.py`), committed **32** multi-vendor NOS + live AWS hardware/cloud ground-truth scenarios in `testdata/scenarios/lab_validation/` (`129/129` total declarative scenarios passing), and drove **25** additional `Medium`-confidence Batfish issues to **`94–95% High`** (`236 / 256` = **`92.2%` High** across all completed issues):
  - **Hardware & Cloud Lab Replay (`testdata/scenarios/lab_validation/`, `declarative_scenarios`, `aws.rs`, `traceroute.rs`, `control_plane.rs`):** Extended `schema_version: 1` scenarios with per-device `cli_outputs`, live `connectivity_probes` (`ping`/`nmap`/`connectivity.yaml`), and `sickbay` provenance; aligned PAN-OS `pre_nat_zone_policy` forward/return session matching (`lv_palo_alto_nat_9`), node-local BGP `color`/`tag` session stripping (`lv_junos_policy_color`), hyphenated confederation peer ranges & empty-AS MED comparison, RFC 5549 `fe80::` `BgpInterfaceNeighbor` peering (`lv_eos_ceos_bgp_unnumbered`), EOS undefined route-map permit & main-RIB `aggregate-address` origination (`lv_eos_bgp_aggregate`), PE-to-CE eBGP export of tenant-VRF `EvpnType5` routes (`lv_cisco_xr_ios_vpnv4`), and AWS Subnet NACL directionality, 1:1 IGW Elastic IP NAT, NAT Gateway `private-eni` ownership, isolated-subnet PBR blackholing, and S3/Interface VPC Endpoint return routes (`lv_aws_shared_vpc`, `lv_aws_traffic_in_igw_out_ngw`, `lv_aws_vpc_endpoints`).
  - **25 `Medium -> High` Batfish Closures (`batfish_medium_closures.rs`):** Raw Panorama XML export parsing & HA merging (`parse_panorama_export_xml`, `flatten_panorama_ha_xml_pair`, `#8620`/`#7698`/`#5910`), EOS MLAG `reload-delay mode lacp standby` & NX-OS `OSPFv3` `summary-address` (`#10089`), EOS `aaa group server tacacs+` IR extraction & emission (`#8156`), EOS `varp_virtual_router_mac` (`#7863`), IR/codec/Minesweeper relative `set_local_preference_op` (`#8172`), NX-OS `set as-path prepend auto` (`#10108`), automatic per-vendor `PolicyVendorSemantics` on `NeutralConfig` (`#8853`), IOS VRF-scoped `crypto keyring` -> `Tunnel` PSK auto-binding (`#8104`), NX-OS EIGRP↔BGP `redistribute` parity (`#8313`), protocol-agnostic Linux `conntrack` UDP/ICMP session tracking (`#234`), negated `! --match-set` CIDR complement + IPv6 `family inet6` + `hash:ip,port` `ipset` (`#9352`), dual-stack `inet` + IPv6 NAT + `emit_nftables_ruleset` (`#8965`), PAN-OS IPv6 hybrid `address-group` resolution & full `emit_palo_alto_set` NAT/BGP/logical-router emission (`#4921`/`#8326`/`#10592`/`#10591`/`#10441`/`#8347`), EIGRP `auto-summary` cross-boundary component suppression (`#8312`), `Dataplane::from_snapshot_with_seed` (`#5586`), `Dataplane::is_tunnel_endpoint_reachable_fib` + `from_snapshot_with_verified_tunnels` (`#3543`), multi-IP F5 `snatpool` symbolic BDD source rewrite (`#3243`), and Junos EVPN Type-4 ESI DF election (`#6303`).
- Completed all 29 remaining in-scope `batfish/batfish` partial/deferred/medium issues and cataloged/implemented all 47 actionable [`batfish/lab-validation`](https://github.com/batfish/lab-validation/issues) hardware and cloud parity issues (`hier_config_ir`, `hier_config_codecs`, `hier_config_cloud`, `hier_config_dataplane`, `hier_config_questions`):
  - **BGP & Route Policies:** Junos `then default-action accept/reject` (`#10576`), `policy-options condition` `if-route-exists` (`#6765`), static-route `as-path` (`#7001`), aggregate `as-path aggregator` (`#1238`), `color`/`color2` (`#10488`), `from instance` (`#6398`), export-only `then next-hop self` (`LV#189`), sequential `CommunityOp` (`LV#188`/`LV#185`), `next term`/`accept` terminators (`LV#184`), `MetricExpr` multiplier/offset (`LV#183`), `from protocol` (`LV#129`/`LV#116`), and BGP `loops <N>` (`LV#44`); Cisco/EOS/NX-OS signed `MetricOp` (`#6338`), `ip extcommunity-list`/`set extcommunity` (`LV#21`), RFC 5549 `extended-nexthop` & `ip forward` (`#2926`), EOS local weight `0` & aggregate `Incomplete` origin (`LV#152`/`LV#7`/`LV#6`/`LV#141`), FRR `remove-private-AS` loop-safe stripping (`LV#265`/`LV#264`/`LV#263`), PAN-OS default `remove-private-as` & `redist-rules` (`LV#50`/`LV#47`), and EIGRP connected-subnet BGP redistribution (`LV#19`).
  - **IGP, BFD, EVPN/VPNv4, SR-OS & SONiC:** Vendor-independent `bfd` IR (`#9736`) + `BfdSessionCompatibilityQuestion`, Junos IS-IS BFD timers & DIS hold-time/priority (`#1607`/`#1606`), `ospf3 realm` IPv4-unicast SPF (`#8321`), IOS-XR lowest-index OSPF router-ID (`#7868`), OSPF `max-metric` summary-LSA/include-stub (`#6071`/`#6070`), `ip ospf mtu-ignore` & hardware MTU enforcement (`LV#39`), XR OSPF `cost-fallback` (`LV#51`), zero-residual XR SR-MPLS/Flex-Algo/TI-LFA IR (`#10136`), EIGRP `match metric [external] +-` & `match source-protocol` (`#2070`), NX-OS VRF OSPF & bidirectional OSPF↔EIGRP redistribution (`LV#27`/`LV#26`/`LV#24`), named-mode EIGRP 64-bit wide metrics (`LV#15`), Junos static `no-resolve` & `resolution rib` filtering (`LV#45`/`LV#46`), Connected VRF-leak `AD = 0` (`LV#18`), EVPN Type-3 local RD / Type-5 `origin` & `as_path` / Junos `auto-export` & `virtual-gateway-address` / IOS & XR `vpnv4` MPLS L3VPN (`LV#156`/`LV#118`/`LV#117`/`LV#115`/`LV#114`/`LV#69`), Nokia SR-OS per-VPRN interfaces, `ecmp` default `1`, and `policy-options` (`LV#203`/`LV#200`/`LV#194`), and SONiC `PORT` speed/MTU/admin extraction (`LV#232`).
  - **Security, ACL, NAT, QoS, Interfaces & AWS Cloud:** EOS ACL `ttl`/`tracked` (`#8232`), Junos `from dscp` 64-bit `dscp_mask` interning with 0-byte `PackedIpv4AclLine`/`PackedIpv6AclLine` growth (`#7950`), IOS `ip nat ... route-map ... reversible` (`#7137`), multi-vendor uRPF (`#8078`), Junos `from interface`/`interface-group`/`filter group` (`#6186`), IOS CBAC uninspected-peer return flows & multi-ACE ZBFW (`#1296`/`#1260`), XR negated `class-map` QoS (`#1835`), Junos `reth` redundancy bandwidth & `l2-interface` static ARP (`#10400`/`#6185`), `snmp_trap_link_status` (`#5686`), `local-proxy-arp` (`#6128`), Junos SRX `SELF`-zone host-bound default-deny (`LV#34`), Cumulus `link-speed` & `auto` stanzas (`LV#43`), and AWS multi-account Shared VPCs, stateful NAT Gateways, per-ENI Security Groups, VGW/S3 endpoint filtering, and NLB client-IP/self-hairpin enforcement (`LV#28`/`LV#30`–`LV#33`/`LV#35`–`LV#36`).
- Unified ergonomic `Network`, `Packet`, `Traffic`, `DeviceHandle`, `QueryResult`, domain namespaces (`routing`, `security`, `topology`, `hygiene`), strongly-typed result models, and true Copy-on-Write lazy `StagedNetwork` (`hier_config_questions`, `hier_config_py`, `hier_config.experimental`):
  - Single lazy-by-default `Send + Sync` (`&self` in Rust) `Network` entrypoint (`Network.open()`, `from_files()`, `from_configs()`, `.preload()`, Python container protocol `len(net)`/`"fw-01" in net`/`iter(net)`, `net["fw-01"]` `DeviceHandle`, `add_layer1_edge()`, `apply_facts_json()`, and end-to-end `(node, vrf, interface)` `StartLocation` tracing) replacing the need to juggle separate eager/lazy snapshot classes or 75 flat Batfish-style methods.
  - Human-friendly `Packet.tcp()`/`udp()`/`icmp()` concrete builders (accepting both typed `IpAddr` and `&str` in Rust) and `Traffic.any()`/`tcp()`/`udp()`/`icmp()` symbolic builders, positional glob node selectors (`"fw-*"` in both Rust and Python), `Verdict(StrEnum)`, safe `TraceResult` (`assert_accepted`/`assert_denied`, no ambiguous `__bool__`), `PolicyPathResult`, `QueryResult[T]` and `AnswerTable` parity (`assert_empty`, `to_columns`, `__getitem__`), lazy `Network.audit(suite)` and differential `StagedNetwork.audit(suite)`, first-class `StagedNetwork` (`Deref<Target = Network>` in Rust, direct namespaces in Python, `NeutralConfig` → `WorkflowRemediation` rendering, and `FlowChangeRecord` diagnostics + `assert_no_new_exposures()` on `ReachabilityDiff`), and full `LazySnapshot` question parity.
- Demand-driven ("working in reverse") local `LazySnapshot` (`hier_config_questions`, `hier_config_py`, `hier_config.experimental`):
  - Points at a local directory (`LazySnapshot.from_dir()`), explicit file list (`LazySnapshot.from_files()`), or in-memory config map (`LazySnapshot.from_configs()` / `from_map()`) with zero upfront file reads or parsing.
  - Routes questions across four pull tiers (`Tier 0` node-local policy/hygiene, `Tier 1` 1-hop neighborhood/session compatibility, `Tier 2` scoped path / Cone-of-Influence traceroute & `policy_path`, and `Tier 3` fleet-wide queries & `materialize()`), reusing already-hydrated devices across calls and matching eager `NetworkSnapshot` answers bit-for-bit.
- Tier A Performance & Memory optimizations (`hier_config_ir`, `hier_config_codecs`, `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions`, `hier_config_py`):
  - **Post-ingest `mimalloc` allocator purge (R1):** audited `purge_allocator()` (`mi_collect(true)`) invoked after `load_batch_parallel_inner` so transient parser `Tree` arenas are returned to the OS immediately.
  - **Prefix-independent BGP policy memoization (0.8):** added `RoutePolicy::is_prefix_independent()` and `(PathAttrId)` outcome memoization in `compute_peer_export_entries`, eliminating redundant community reconstruction, AS-path cloning, and policy re-evaluation across routes sharing BGP path attributes.
  - **Compact `VlanSet` (R5b):** replaced `BTreeSet<u16>` on `NeutralInterface.allowed_vlans` and `EffectiveSwitchportSettings.allowed_vlans` with `VlanSet` (zero-alloc 4-VLAN inline storage promoting to a fixed 512-byte 4,096-bit bitmap for wide trunks, wire-compatible JSON array serde).
  - **Multi-tenant VRF underlay memoization:** memoized per-device remote VTEP underlay egress resolution across tenant VRFs in `append_evpn_type5_rib_routes` and concrete+symbolic VXLAN underlay reachability across shared VTEP pairs in `verify_vxlan_underlay_reachability_with_inner_mtu`.
- Tier 0 Fleet Memory, Convergence & SIMD Wave 2 optimizations (`hier_config_ir`, `hier_config_dataplane`, `hier_config_questions`, `hier_config_batfish_compat`, `hier_config_py`):
  - **Sub-2 GiB Fleet Memory (0.1–0.3 / R1c, R5a, R6):** zero-rules `ResidualConfig::empty_for_platform()` avoiding `~28.5 KiB`/device stock `DriverRules` cloning when `retain_residual=False`, heaviest-first descending-size sorting for both file and text batch loads in `load_batch_parallel_inner`, and `NeutralConfig::strip_structure_ref_line_text()` + `structure_references.shrink_to_fit()`.
  - **Lazy Selective Workflows & Zero-Clone BGP Convergence (0.7–0.8):** switched `DifferentialReachabilityQuestion::execute_snapshots`, compat/audit workflows, and `hier_config_batfish_compat` runner to `Dataplane::from_snapshot_lazy()`; replaced chunk-barrier initial RIB computation with single-scope `AtomicUsize` + bounded `sync_channel` streaming; upgraded `evaluate_bgp_batch` / `converge_bgp_iteration` to worker-sized `AtomicUsize` dynamic work-stealing; and eliminated redundant `communities` cloning and early-rejected `distribute_list_in` allocations in `import_cached_bgp_route`.
  - **SIMD Wave 2 (0.9 / `#7–#8`):** upgraded `BddArena::mark_reachable_slots` and `rehash_unique_table` to 16-slot SIMD empty-group skipping via `hier_config_simd::probe_empty_group16_simd`, and added `PrefixArena::lookup_canonical` + `lookup_v4_batch8` wired into `longest_prefix_match_packed`.
- Top-3 experimental roadmap verification features (`hier_config_questions`, `hier_config_py`):
  - **Virtual Traceroute & Firewall Policy-Placement Awareness (Feature 2.7)**: `PolicyPathQuestion` (`NetworkSnapshot.policy_path()`) tracing forward and stateful reverse ECMP paths with per-hop VRF, security zone, pre-/post-NAT 5-tuples, matched ACL/zone-policy rule & action, asymmetric stateful return-path risk, exact minimal enforcement cut-set, and epistemic verdict.
  - **Zero-Config Resiliency Scanner, Control-Plane Security Assertions & Route-Leak Fault Injection (Features 1.2 & 1.3)**: `ResiliencyScannerQuestion` / `find_resiliency_issues()` (`NetworkSnapshot.find_resiliency_issues()`) detecting single-link/single-device SPOFs (Tarjan bridges), MLAG orphan ports, untracked static routes, FHRP/STP trombones, post-failure asymmetric stateful firewall failover, recovery-timer SLO violations (OSPF/BGP/IS-IS + BFD), and post-failover capacity degradation; `ControlPlaneSecurityQuestion` (`NetworkSnapshot.control_plane_security()`) auditing BGP max-prefix, MD5/TCP-AO auth symmetry/mismatches, eBGP import/export policies, and `CoPP`/protect-RE filters; and `RouteLeakSimulationQuestion` (`NetworkSnapshot.simulate_route_leak()`) quantifying RFC 1918, default-route, more-specific hijack, and custom-prefix BGP leak blast radii with optional quarantine simulation.
  - **Bonsai-Style Site Symmetry Clustering & Automated Snowflake Detection (Feature 2.4)**: `SiteSymmetryQuestion` (`NetworkSnapshot.site_symmetry()`) computing IP/ASN/hostname-agnostic structural fingerprints (`extract_device_signature`, `extract_config_signature`, `jaccard_similarity`), clustering isomorphic sites into canonical cohorts, and flagging structural snowflakes with nearest-cohort similarity and missing/extra feature diffs.
- Vendor-neutral configuration IR (`hier_config_ir`), decoupled vendor codecs (`hier_config_codecs`), and Python `NeutralConfig` facade supporting bidirectional lowering (`from_hconfig`), lossless same-vendor round-tripping across all 14 `Platform` variants via residual `HConfig` subtree preservation (`residual_config`), fail-closed cross-vendor rendering (`to_hconfig(strict=True)` raising `UnmodeledResidualError`), opt-in audit rendering (`to_hconfig_with_audit`), and `SecretValue` credential redaction (`to_json(include_secrets=False)`).
- Multi-device network topology, deterministic dataplane, and Batfish-equivalent verification stack (`hier_config_topology`, `hier_config_dataplane`, `hier_config_questions`, `hier_config_batfish_compat`) exposed to Python via `NetworkSnapshot`, `Flow`, `Trace`, `AnswerTable`, `AssertionResult`, `NetworkAuditSuite`, `AuditReport`, `AuditFinding`, assertion helpers (`assert_all_flows_accepted`, `assert_no_flows_accepted`, `assert_no_shadowed_filter_lines`, `assert_zero_undefined_references`), protocol session questions (`bgp_session_compatibility`, `ospf_session_compatibility`, `isis_edges`, `isis_session_compatibility`), and `WorkflowRemediation.differential_reachability()`.
- Fixed-point OSPF (including stub, totally-stubby, NSSA areas, and E1/E2 external redistribution), IS-IS (Level 1 / Level 2), eBGP/iBGP (including confederations, dynamic peer listen ranges, VRF route-target leaking, and `RoutePolicy` evaluation), and EVPN/VXLAN (Type-2/Type-3/Type-5) control-plane convergence; ACL object-group expansion, source/destination NAT, Policy-Based Routing (PBR), and object-tracker evaluation; symbolic BDD header-space reachability and ACL line-shadowing analysis; declarative `NetworkAuditSuite` intent and differential regression checks; and upstream Batfish Tier 1 + Tier 2 parity via `hier_config_batfish_compat` and `scripts/run_batfish_parity.py`.
- Thin `NetworkSnapshot` Python FFI queries for IP ownership, RIBs, and overlays: `ip_owners()`, `lpm_routes()`, `bgp_rib()`, `vxlan_edges()`, `evpn_rib()`, `vxlan_vni_properties()`, `mlag_properties()`, `vrrp_hsrp_properties()`, and `ipsec_edges()`.
- Five device-class network verification modules implemented in Rust and exposed via thin Python FFI veneers on `NetworkSnapshot` and `NeutralConfig`: Spanning Tree Protocol (`stp_topology()`), Security Zones & Stateful Firewall Sessions (`zone_policies()`), VIP/Pool Load Balancing for F5 BIG-IP / A10 ACOS / HAProxy (`virtual_servers()`), Transparent L2/SFC Inline NFV Chaining & SD-WAN SLA Path Selection (`nfv_chains()`, `sdwan_paths()`), and Linux Network Stack (`ip rule`, `iptables`/`nftables`, `tc` QoS via `NeutralConfig.from_linux_text()` and `linux_tc_qos()`).
- Full Batfish parity wave implemented in pure Rust (`hier_config_ir`, `hier_config_codecs`, `hier_config_dataplane`, `hier_config_questions`, `hier_config_batfish_compat`) and exposed via thin `NetworkSnapshot` PyO3 FFI veneers: EIGRP & RIP control-plane convergence (`eigrp_edges()`, `routes(protocols=["eigrp", "rip"])`), pure-Rust Minesweeper symbolic BGP route-policy verification (`search_route_policies()`, `compare_route_policies()`), dataplane loop/multipath/filter/prefix analysis (`detect_loops()`, `multipath_consistency()`, `compare_filters()`, `find_matching_filter_lines()`, `prefix_tracer()`), introspection/diagnostics/outliers/specifiers (`file_parse_status()`, `node_properties()`, `defined_structures()`, `referenced_structures()`, `outliers()`, `compare_same_name()`, `resolve_node_specifier()`, `resolve_interface_specifier()`), complete 75-template Batfish question catalog coverage, and a 314-file Batfish grammar corpus harness.
- User guides for [Vendor-Neutral Configs](docs/experimental/vendor-neutral-configs.md) and [Network Analysis](docs/experimental/network-analysis.md), plus CI Rust line-coverage enforcement (`--fail-under-lines 90`) across all pure-Rust workspace crates.
- [Experimental Roadmap, Architecture & Verification](docs/experimental/roadmap/index.md) design suite covering [1,000,000-device scale](docs/experimental/roadmap/million-device-scale.md), [Git-like topology branching, federated IaC composition & Dolt vs. PostgreSQL/SQLite storage](docs/experimental/roadmap/branching-and-storage.md), [programmatic service exposure (gRPC, Arrow Flight, REST, Dual-Mode SDK & MCP)](docs/experimental/roadmap/service-exposure.md), and [telemetry-driven least-privilege policy synthesis (`excess = actual - utilized`)](docs/experimental/verification/excess-reachability-and-policy-synthesis.md).
- Fleet-scale performance and memory optimizations: parallel Rust batch loaders (`NetworkSnapshot.load_devices_parallel`, `load_files_parallel`), cached `Arc<SynthesizedTopology>` and `Arc<NetworkSnapshot>` sharing across `edges()` and `Dataplane`, `edges(..., summary=True, limit=...)` compact L2 broadcast-domain mode, zero-double-clone `lower_tree_model_only_ref`, recursive `NeutralConfig::shrink_to_fit()`, parallel initial RIB computation with dirty-set incremental control-plane convergence, lazy per-VRF FIB compilation, `RouteArena`-packed `DataplaneInner` storage, and pool-deduplicated `CompactEvpnTables`.
- Sub-600 MiB 5,000-device (`56.23M`-route) dataplane memory optimizations (`hier_config_dataplane`, `hier_config_questions`): shared `RelativeVrfFib` equivalence-class loop pruning with bounded wave sweeping in `DetectLoopsQuestion`, deduplicated `DecTableV4`/`DecTableV6` cut extraction and `O(1)` `VrfFib::has_ecmp()` fast-skip in `MultipathConsistencyQuestion`, masked upstream base-table sharing with local-static separation in `SharedRibCache` (`PackedVrfRib`/`PackedBgpTable`), 8-byte `CompactOspfEntry` + degree-1 OSPF stub folding in `OspfState`, zero-copy `TableStorage::LazySegmented` backing for `RoutesQuestion`, outer `OnceLock` lazy unpacking maps on `ConvergedState`, multi-hop eBGP next-hop LPM / peer export-policy caching + degree-1 BGP stub deferral, stateful `zone_policies` line-shadowing in `FilterLineReachabilityQuestion`, Rust/Python scale regression tests (`scale_regression.rs`, `test_scale_regression.py`), and large-scale Enterprise / Service Provider / Hyperscaler archetype benchmarks in `BENCHMARKS.md`.
- Explicit Layer 2 broadcast-domain boundary introspection (`BroadcastDomainBoundary`, `is_l3_boundary_interface`, `Layer2Topology::broadcast_domain_boundaries`), 14-platform bidirectional codec reversibility invariant tests (`crates/hier_config_codecs/tests/reversibility_invariants.rs`), and the `hier-config-codec-gap-audit` developer skill.
- Public cloud network modeling (`hier_config_cloud`) supporting **AWS** (`load_aws_json`, including Transit Gateway per-attachment route tables, VPC Endpoints/PrivateLink, AWS Network Firewall, Direct Connect Gateway, and Client VPN), **Azure** (`load_azure_json`, including VNet Peering, Azure Firewall, Application Gateway, and ExpressRoute), and **GCP** (`load_gcp_json`: VPC Networks, Subnetworks with secondary ranges, priority/tag-scoped Firewalls with GCP implied rules, custom Routes, VPC Network Peering with automatic subnet & custom-route exchange, Cloud Routers with eBGP peering & Cloud NAT SNAT, Cloud VPN Tunnels, Cloud Load Balancing Forwarding Rules, and Compute Engine Instances).
- Dataplane and control-plane Batfish parity wave (`hier_config_dataplane`, `hier_config_ir`, `hier_config_codecs`): EVPN Type-5 VTEP VXLAN underlay encapsulation & Route-Target-indexed cross-VNI Type-5 import, ARP-failure internal-owned IP disposition (`dstInSubnet_dstOwned` -> `NeighborUnreachable`), BGP `advertise-external` & cross-VRF `forwarding-context` (`session_vrf`) sessions, OSPFv2 virtual links / RFC 3101 multi-ABR NSSA Type-7→Type-5 translator election / ABR Type-3 `area_ranges`, Cisco ASA Twice-NAT 3-section ordering / Junos SRX multi-pool NAT / FortiOS `vip` & `ippool` NAT, recursive `ApplicationGroup` L4 signature matching, deeper F5 BIG-IP TMSH/iRule & A10 ACOS lowering, and central firewall manager inheritance flattening for Panorama (`DeviceGroup` pre/local/post-rulebase + object overrides) and FortiManager (ADOM header/package/footer + per-device dynamic mappings).
- Portable runtime-dispatched `fearless_simd` kernels (`hier_config_simd`) wired across the parser, IR, dataplane, and questions: 4-lane `u64x4` 128-bit structural hashing + 4-slot `MinHash` sampling, 96-byte (`8`-entry `u32x8`) block-skipping in `diff_packed_against_base`, and monotonic shadow-mask cursors in `SharedRibCache` / `PackedVrfRib` / `PackedBgpTable` (`route_arena.rs`); 32-byte `u8x32` `SplitLines` boundary/newline-count, `leading_ascii_spaces_simd`, and `tokenize_ascii_words_simd` (`parser.rs`); SIMD `parse_ipv4_simd` / `format_ipv4_u32_simd` (`primitives.rs`); 8-wide IPv4 `PrefixList` (`ge`/`le`) and route-map ACL prefix matching (`routing.rs`); 8-lane `mask_ipv4_prefix_lengths_simd` + `PrefixArena` active-length bitmasks in `longest_prefix_match_packed`, composite `u64` BGP best-path `argmin_u64_simd`, and 8-bit LSD radix sorting for `DirectVrfRib` & `SweepEvent`s (`control_plane.rs`, `analysis_questions.rs`); 8-lane `u16x8` dense `CompactOspfEntry` non-empty/overflow slot scanning (`ospf_advanced.rs`); 8-DEC parallel `PrefixTrie::lookup_v4_batch8` + SIMD DEC binary search in `FactoredReachabilityEngine` (`fib.rs`, `atomic_predicates.rs`); 8-wide IPv4 `ZonePolicyRule` batching (`firewall.rs`) + 2-wide `u64x4` IPv6 ACL evaluation (`acl.rs`); complete `HybridBitSet` SIMD algebra (`bitset.rs`); and SIMD `Constant`/`RLE` auto-compression in `ColumnarColumn` (`answer.rs`).
- Demand-driven `LoweringMode::ActiveOnly` lowering (`active_only=True` default on `NetworkSnapshot` batch loaders), provenance-tracked `dormant_roots` / `dormant_structures` (keeping `UnknownsLedger` and `ParseWarning` free of false positives while preserving `< 1 ms` `unused_structures()` / `defined_structures()` and `hydrate_device()` on-demand promotion), `FleetPolicyStore` content-addressed object/zone-policy deduplication, and Pass 1–3 multi-vendor codec gap closures across FortiOS, Aruba AOS-CX, HP ProCurve, Cisco IOS/NX-OS/XR, and Arista EOS.
- Generalized `NatRule` (`hier_config_ir`, `hier_config_codecs`, `hier_config_dataplane`) to support IPv4, IPv6, NAT64, NAT66, and L4 port-forwarding (`ip_protocol`, `match_port`, `translated_port`) across codecs and `apply_concrete_nat`; added unified topology-wide `NatRulesQuestion` (`NetworkSnapshot.nat_rules(...)`) with optional load-balancer `virtual_servers` inclusion and deduplication; expanded multi-scale benchmarks to dual-stack IPv4 + IPv6 with active `RoutesQuestion` row materialization and removed the obsolete `Target` column; and fixed dual-stack OSPFv2/EIGRP/RIP edge filtering, IPv6 atomic-interval loop pruning in `DetectLoopsQuestion`, and egress-subnet-scoped owned-IP BDD encoding in `SymbolicReachabilityEngine`.
- FortiOS FQDN, wildcard-FQDN, Internet Service Database (ISDB), and L7 webfilter / URL-filter modeling (`hier_config_ir`, `hier_config_codecs`, `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions`, `hier_config_py`): `NetworkObjectGroup.fqdns`, `ZonePolicyRule.internet_services` & `webfilter_profile`, `NeutralConfig.webfilter_profiles` (`WebfilterProfile`/`WebfilterUrlEntry`), lossless bidirectional FortiOS round-tripping, offline deterministic `RuntimeResolutions` on `NetworkSnapshot` (`with_fqdn_resolutions` / `with_isdb_resolutions`, Python `set_fqdn_resolutions` / `set_isdb_resolutions`), `L7FlowContext` URL allow/block evaluation in `TracerouteEngine`, and `UnknownsLedger` epistemic `Conditional` downgrades for unresolved FQDNs/ISDB selectors and L7-gated permits.
- Native JSON declarative test-scenario format (`testdata/scenarios/*.json`) with an unconditional Rust runner (`crates/hier_config_questions/tests/declarative_scenarios.rs`), relocated non-Batfish suites (`scale_regression.rs`, `metamorphic_invariants.rs`, `parser_fuzz_invariants.rs`) out of `hier_config_batfish_compat` into native crates, and added a strictly deterministic one-way Batfish `.ref` -> native JSON converter (`scripts/convert_batfish_ref.py`) with byte-for-byte idempotency tests (`tests/unit/test_convert_batfish_ref.py`).
- Major symbolic ACL engine speedup (`hier_config_dataplane`, `hier_config_questions`): exact protocol/port/prefix bounding-box indexing + 256-protocol fast-proof + restricted `local_blockers` ROBDD differences in `filter_line_reachability`, plus address-family early skip, structural deduplication, multi-threaded unique-ACL solving, and restricted short-circuit top-down witness search with `O(1)` zero-BDD fast path in `SearchFiltersQuestion` (Heavy Enterprise Policy 32k-ACL warm p50: `searchFilters` `134.28 ms -> 1.06 ms` / **126x faster**, `filterLineReachability` `61.56 ms -> 1.18 ms` / **52x faster**, overall Heavy Policy warm total `211.81 ms -> 18.88 ms`).
- IPv4/IPv6 and VPNv4/VPNv6 feature symmetry wave (`hier_config_ir`, `hier_config_dataplane`, `hier_config_questions`): added `NetworkObjectGroup.ipv6_prefixes`, `Ipv6AclLine.{src,dst,service}_object_group` + `expand_ipv6_object_groups*` / `test_ipv6_filter_with_config` / `ipv6_filter_line_reachability_with_config`, 128-bit bounding-box indexed `ipv6_filter_line_reachability` and $O(1)$ zero-BDD direct witness `search_ipv6_acl_witness`, IPv6 ACL support in `UnknownsLedger` & `NeutralConfig::expand_active_structures`, dual-stack IPv6 PBR (`eval_concrete_pbr` & `partition_symbolic_pbr`), symbolic NAT66 (`symbolic_rewrite_ipv6` & `symbolic_preimage_ipv6`), IPv6 ACL route-policy matching (`ipv6_acl_matches_route_prefix` & `evaluate_route_policy_with_all_acls` wired into VRF leaking and Minesweeper), and VPNv6 EVPN Type-5 export honoring `BgpIpv6UnicastConfig`.
- Symbolic reachability and control-plane convergence optimizations (`hier_config_ir`, `hier_config_topology`, `hier_config_dataplane`): restricted short-circuiting top-down ACL evaluation in `SymbolicReachabilityEngine` (`eval_ipv4_interface_acl` / `eval_ipv6_interface_acl`) and `FactoredReachabilityEngine` (`compile_ipv4_acl_restricted` / `compile_ipv6_acl_restricted`), zero-alloc fast paths in `matches_as_path_regex`, pure-L3 early exit in `Layer2Topology::synthesize`, split `peer_dependents_by_key` / `rib_dependents_by_key` + silent-stub convergence + deferred final RIB application for protocol-invariant topologies, direct-connected recursive RIB fast path, small-table linear interning in `DirectVrfRib` / `BindingBuilder` / `intern_action_set`, and raised `parallel_worker_count` thread-spawn threshold (`< 64` items) — accelerating Heavy Enterprise Policy warm `reachability` from `8.92 ms -> 219 us` (**40.7x faster**) and `dataplane_converge` from `1.73 ms -> 520 us` (**3.3x faster**), cutting overall Heavy Policy warm total from `18.88 ms -> 9.24 ms`.
- Added [Batfish Open Issues Catalog](docs/experimental/roadmap/batfish-open-issues.md), cataloging all 296 open `batfish/batfish` issues (PRs excluded) against `hier_config` v4 by domain category, relevance (`Direct`, `Partial`, `Already Addressed`, `Not Relevant`), priority (`P0–P2`), and ease-of-addressing confidence (`High`, `Medium`, `Low`).
- Addressed all 68 `Direct` + `P0`/`P1` + `High`-ease Batfish open issues within `hier_config` (`hier_config_ir`, `hier_config_codecs`, `hier_config_cloud`, `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions`) with dedicated regression suites:
  - **BGP & Route Policies**: local-IP `NEXT_HOP` rejection, RFC 1997 `NO_ADVERTISE`/`NO_EXPORT`/`NO_EXPORT_SUBCONFED` suppression, confederation internal/split-horizon fixes, independent `maximum_paths_ebgp`/`maximum_paths_ibgp`, custom BGP admin distances (`distance_ebgp`/`distance_ibgp`/`distance_local`), `maxas_limit`, `bestpath_med_missing_as_worst`, `redistribute_internal` gating into EIGRP & OSPF, EIGRP↔BGP redistribution, expanded community-list AND semantics, `remove_private_as_all`/`replace_as`, `filter_list_in`/`out`, `default_local_preference`, `set_as_path_replace_all`, and `match_interfaces`.
  - **IGP & Routing Sessions**: OSPF Type-7→Type-5 NSSA translator-role, configurable intra/inter/external OSPF admin distances & `area_ranges` `override_metric`, `redistribute_eigrp` keyed by ASN + `default_metric`, BGP unnumbered/VRF/session-status compatibility (`BgpSessionCompatibilityQuestion` / `BgpSessionStatusQuestion`), `OspfSessionCompatibilityQuestion` passive & mismatch reporting, `DefinedStructuresQuestion` / `ReferencedStructuresQuestion` / `UndefinedReferencesQuestion` coverage, and `RoutesQuestion` protocol filtering.
  - **Juniper Junos & SRX**: `lo0` protect-RE host-bound filter evaluation in `TracerouteEngine`, global security policies & `source-address-excluded`/`destination-address-excluded` negation, VPLS/EVPN `routing-instances`, BGP `advertise-inactive`/`multipath multiple-as`, prefix-list `apply-path`, OSPF `external-preference` & `area-range override-metric`, and static route `as-path`/attributes.
  - **FortiOS & Linux**: `ZonePolicyRule` `negate_src_addresses`/`negate_dst_addresses`/`negate_services` (concrete & BDD evaluation), FortiOS nested `config ipv6` & VDOM-scoped address objects, and Linux `iptables`/`ip6tables` `-m state`/`-m conntrack` dual-stack parsing.
  - **Cisco IOS / IOS-XR / ASA & Arista EOS**: EOS admin-up default, fully-specified static routes & ACL `ttl`/`hop-limit`/`tracked`; IOS static `permanent`, ISIS `route-map` refs & `ip nat inside source route-map`; IOS-XR 4-byte ASN `extcommunity-set rt`, VRF BGP redistribute & mixed IPv4/IPv6 `prefix-set`; ASA recursive `object-group service`/`protocol`, built-in service objects & deferred case-insensitive `access-group`.
  - **Cloud & IPsec/DMVPN**: AWS DXGW↔TGW unidirectional `allowed_prefixes`, AWS VPC RouteTable `NetworkInterfaceId` (ENI) targets, and multipoint GRE/DMVPN + wildcard `0.0.0.0` IKEv2 keyring handling.
- End-to-end modeling confidence & parity hardening wave (`hier_config_codecs`, `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions`, `scripts/convert_batfish_ref.py`):
  - Wired vendor CLI parsers & emitters across Cisco IOS, NX-OS, Arista EOS, and Juniper Junos for all 15 newly added BGP/OSPF/EIGRP IR fields plus native strict Junos SRX `#1237` `source-address-excluded` / `destination-address-excluded` lowering & emission, backed by a 7-vendor `ir_to_cli_coverage_guardrail` suite (`cli_ir_wiring_and_guardrail.rs`).
  - Added per-device and fleet `NetworkSnapshot::modeling_coverage()` (`DeviceModelingCoverage`, `ModelingCoverageSummary`) and path-scoped `EpistemicVerdict` (`Proven`/`Conditional`/`Unverifiable`) on `TracerouteQuestion`, `ReachabilityQuestion`, and `NetworkAuditSuite` (`epistemic_and_coverage.rs`).
- Core engine performance optimizations, declarative scenario suite speedup (`5,327 ms -> 0.78s` at `opt-level = 0` while maintaining `88.02%` pure 6-crate and `92.03%` combined 8-crate CI coverage floors), non-`hier_config_core` workspace test pipeline speedup (`17.19s -> 2.83s` warm / `70.87s -> 2.83s` cold; `54.49s -> 24.23s` test compile), and Rust/PyO3 benchmark parity fixes (`hier_config_core`, `hier_config_ir`, `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions`, `hier_config_py`, `hier_config_batfish_compat`):
  - Fixed an $O(N^2)$ materialization bug in `AnswerTable::row_at` for `TableStorage::LazySegmented` (237x faster large route-table random access).
  - Fixed `AclStore::intern_arc_ipv4`/`intern_arc_ipv6` pointer-alias cache misses (adding `Weak`-guarded $O(1)$ alias caching) and replaced byte-by-byte 128-bit FNV-1a hashing with 64-bit word-level 128-bit hashing in `canonical_acl.rs` and `FleetPolicyStore` (`acl_intern.rs`), cutting `acl_scale_and_object_groups` from `4.23s -> 0.27s` (**15.8x faster**); parallelized `CompactEvpnTables::unpack_all` via `parallel_worker_count()`.
  - Consolidated 109 tiny sequential integration test binaries across the 7 non-core Rust crates into per-crate parallel `tests/integration/main.rs` harnesses (keeping `declarative_scenarios` and `engine_and_api_invariants` standalone for CI), parallelized `batfish_vendor_corpus_sweep` and `scale_regression::load_snapshot`, and disabled empty doctest runs (`doctest = false`) on the 8 non-core crates with zero doctests.
  - Replaced global `RwLock` driver/regex caches with lock-free `[OnceLock<Arc<Driver>>; 14]`, one-time `PreparedStockDriver` validation/compilation in `parser.rs`, and thread-local L1 `FxHashMap` caches in `regex_cache.rs` and `cached_as_path_regex`, plus zero-allocation fast paths in `CommunityList::matches`.
  - Tightened BGP stub deferral and `is_silent_stub_after_iter1` scoping per `(device, vrf)` / peer ASN in `control_plane.rs`, added `Dataplane::shares_routing_inputs()` using `compute_active_structure_closure()` for `O(1)` `fork_with_snapshot` reuse across dormant policy changes, and skipped `UnknownsLedger::for_traces` in `ReachabilityQuestion` when traversed hops have no residuals.
  - Aligned Rust and PyO3 benchmark parity (`NetworkSnapshot.converge_dataplane(eager_fibs=...)`, shared `Arc<NetworkSnapshot>` + `Arc<SynthesizedTopology>` in `bench_diverse_scale.rs`) and refreshed `docs/experimental/benchmarks.md`.
  - Closed concrete-vs-symbolic parity gaps in `SymbolicReachabilityEngine` (`symbolic.rs` / `nat_pbr.rs`) for Junos `lo0` protect-RE (`#2764`) and IPv6 NAT66, expanded witness-replay cross-checks (`metamorphic_invariants.rs`), and added VRF-scoped `#10574` + combined multi-ASN `redistribute_eigrp`/`redistribute_bgp` tests.
  - Added generated-plus-overlay Batfish `.ref` re-import support (`--overrides-dir` with RFC 6902 JSON Patch / RFC 7396 Merge Patch, `--batfish-commit`, `--manifest`/`--write-manifest`) in `scripts/convert_batfish_ref.py` and recursive `testdata/scenarios/{native,batfish_imported,batfish_overrides}/` discovery in `declarative_scenarios.rs`.
- Phase 1 of the scenario-driven MC/DC testing plan (`declarative_scenarios.rs`, `hier_config_dataplane`, `hier_config_codecs`, `scripts/build.py`):
  - Upgraded `declarative_scenarios.rs` to **Runner v2** supporting Schema v2 (`perturbations`, `layer1_edges`, `cloud`, `external_bgp_announcements`, `operational_facts`, `bgp_rib`, `search_filters`, `routes` protocol filtering) and the automatic **5x Invariant Multiplier** (`NeutralConfig`-only identical CLI emission with empty residual and zero `WorkflowRemediation` diff, explicit checks, concrete↔symbolic witness replay, `ActiveOnly` + `from_snapshot_lazy` + test parallel threshold `2` fast-path equivalence, and `fork_with_snapshot()` ↔ cold `Dataplane` equivalence).
  - Wired IOS/EOS/NX-OS `ip ospf hello-interval` and `ip ospf dead-interval` lowering & emission (`ospf_vrf_codecs.rs`), added pilot Schema v2 scenario `testdata/scenarios/native/ospf_wan_edge_mcdc_matrix.json`, and added optional local nightly MC/DC diagnostic `./scripts/build.py mcdc`.
- Phase 2 of the scenario-driven MC/DC testing plan (**Decision Hygiene**):
  - Decomposed all 14 oversized compound boolean predicates (`> 5` atomic conditions) across Tier A crates (`hier_config_dataplane`, `hier_config_questions`, `hier_config_topology`) into named domain helpers and eliminated all 3 coupled redundant `!x.is_empty() && x.iter().any(...)` checks.
  - Added automated static guardrail `scripts/check_decision_hygiene.py` (with unit tests in `tests/unit/test_decision_hygiene.py`) wired directly into `./scripts/build.py lint` and `lint-and-test` so oversized predicates and coupled conditions cannot regress.
- Phase 3 of the scenario-driven MC/DC testing plan (**12 Realistic Mixed-Vendor MC/DC Matrices + Batfish `.ref` Sync**):
  - Authored all 12 Schema v2 MC/DC matrices under `testdata/scenarios/native/` (`bgp_session_mcdc`, `bgp_bestpath_and_multipath_mcdc`, `bgp_export_and_loop_prevention_mcdc`, expanded `ospf_wan_edge_mcdc_matrix`, `redistribution_and_ad_mcdc`, `zone_firewall_negation_mcdc`, `acl_v4_v6_and_lo0_protect_re_mcdc`, `nat44_nat66_twice_nat_mcdc`, `l2_vlan_stp_mlag_mcdc`, `evpn_vxlan_and_ipsec_mcdc`, `cloud_hybrid_routing_mcdc` across AWS+Azure+GCP, and `negative_and_malformed_inputs_mcdc`), all passing the 5x Invariant Multiplier and strict `NeutralConfig`-only identical CLI emission (Matrices #1–#11).
  - Deterministically imported 4 Batfish `.ref` fixtures into `testdata/scenarios/batfish_imported/` with `manifest.json` and 2 sidecar overrides in `testdata/scenarios/batfish_overrides/`.
- Independent CI-enforced **`92%` scenarios-only Rust line coverage floor** (`rust-scenario-coverage` job in `.github/workflows/build-and-test.yml` and `./scripts/build.py scenario-coverage --fail-under 92`) measuring `declarative_scenarios` alone across all 8 production Rust crates — currently passing at **`92.15%`** (`120,474 / 130,743` lines; `90.66%` functions across **85 native/imported declarative scenarios**).
- **20x scenario-suite & backend dataplane/symbolic speedup** (`cargo test --locked --package hier_config_questions --test declarative_scenarios`: **`25.22s` → `1.25s`** / **20.2x faster**, `llvm-cov` instrumented **`27.93s` → `2.87s`**, with zero modifications to `hier_config_core`):
  - **Symbolic / BDD / NAT backend (`symbolic.rs`, `bdd.rs`, `nat_pbr.rs`, `atomic_predicates.rs`):** replaced `BddId::TRUE` VRF summary widening (~844k redundant `propagate` calls) with exact-flow `(VrfKey, BddId)` memoization, added `RelPrefixTrie` constrained FIB evaluation & lazy sorted owned-IP binary search, SWAR 8-slot packed SwissTable control words & inlined `and()` child short-circuits + zero-alloc `exists_range()` in `BddArena`, and cached NAT/PBR prefix-disjointness pruning (`reachability` **7.2x faster**, `reachability[fork]` **14.8x faster**, `detect_loops` **4.5x faster**).
  - **Control plane, questions & topology (`control_plane.rs`, `fib.rs`, `lib.rs`, `questions.rs`, `analysis_questions.rs`, `batfish_questions.rs`, `layer2.rs`, `layer3.rs`, `stp.rs`, `snapshot.rs`):** switched `DifferentialReachabilityQuestion` & `MultipathConsistencyQuestion` to `reachability_many` + equality short-circuits, replaced `DifferentialRoutesQuestion` full RIB unpack with packed per-`(node, vrf)` merge-walk & equality skip, added `BgpNhResolutionCache` & `StaticPeerResolution` + `Arc<SynthesizedTopology>` reuse in `fork_with_snapshot`, and removed `String` cloning in L2/L3/STP topology synthesis.
  - **Scenario runner & third-party dev-dep profile (`declarative_scenarios.rs`, `Cargo.toml`):** unified `BinaryHeap`+`Condvar` LPT work-stealing pipeline across all CPU cores, `Arc<NetworkSnapshot>` & unchanged base-device/Tree reuse across perturbations, deduplicated self-contained invariant suites on `[fast]`/`[fork]`, and `[profile.dev.package."*"] opt-level = 2`.
- Addressed **155 additional `P0`/`P1`/`P2` (`High` & `Medium` ease) Batfish open issues** across `hier_config` (`3` deferred: `#10576`, `#6338`, `#6765`), bringing total addressed cataloged Batfish issues to **243 / 269** relevant items (`docs/experimental/roadmap/batfish-open-issues.md`):
  - **Wave 1 — Codecs & Cloud (95 issues):** Junos `deactivate`/`apply-path`/`interface-range`/`apply-groups`/EVPN/route-filter/community-regex (`bf_w1_junos_issues`), FortiOS `config router prefix-list`/multi-VDOM/IPsec/7.4+ & PAN-OS/Panorama HA/per-vsys/vwire (`bf_w1_fortios_pan_issues`), Cisco IOS-XE `template`/SSO/`policy-list`/ZBFW/CBAC + IOS-XR parameterized RPL/IS-IS SR-MPLS + ASA multi-context/Object Auto-NAT/EIGRP (`bf_w1_cisco_ios_xr_asa_issues`), NX-OS EVPN/STP/EIGRP/`no route-map` & EOS VARP/AVD-EVPN/`import-localpref`/NAT validation (`bf_w1_nxos_eos_issues`), Linux `ipset`/`nftables` JSON+text + FRR/Cumulus + F5 SNAT/BGP + A10 + dedicated Huawei VRP & HP Comware5 codecs + Aruba AOS-CX (`bf_w1_linux_lb_other_issues`), and AWS SiteLink, multi-ENI source-based routing, TGW/VGW ECMP matching modes, and cloud parse-status tracking (`bf_w1_cloud_issues`).
  - **Wave 2 — BGP, IGP, L2/Topology & Security/Dataplane (47 issues):** BGP `deterministic-med`, RFC 5549, `local-as` prepending/confed stripping/loop detection, Junos main-RIB export & negated policy expressions, conditional `advertise-map`/`inject-map`, seeded tie-breaking (`bf_w2_bgp_issues`); EIGRP inter-AS & bidirectional BGP redistribution, K1–K6 composite metrics & mismatch validation, OSPF `max-metric`, RIP `default-metric`, RFC 5880 BFD negotiation (`bf_w2_igp_issues`); per-L2-domain HSRP/VRRP, Port-Channel switchport inheritance, extended-VLAN SVI status, `vtp mode transparent`/Junos VLAN restriction, IPsec tunnel oper-down, omitted-parent interface dependencies, ordered DNS/NTP/AAA lists, and fast coarse-grained underlay reachability (`bf_w2_l2_topo_issues`); and bidirectional post-NAT & TCP SYN/SYN-ACK/ACK reachability, strict/loose uRPF, Junos `from interface`/`interface-group`, linear `O(Z+R+I)` `ZonePolicyIndex`, `required_transit_nodes` in BDD reachability, `BddArena` singleton preference short-circuiting, `FilterSkipped` traceroute reporting, and egress-IP `src_ip` inference (`bf_w2_sec_dp_issues`).
  - **Wave 3 — Minesweeper, Questions & IS-IS (14 issues):** Minesweeper `AutoAs` peer-AS placeholders, per-vendor read-modify-write attribute semantics, composable `as-path-prepend`, and closed-form relative LP/MED arithmetic (`bf_w3_minesweeper_issues`); `DestinationReachabilityQuestion`, F5 trunk hygiene, Cisco Catalyst predefined CoPP ACLs, `interface_type` column, `TestFiltersQuestion` port-without-protocol diagnostics, `BgpRibQuestion` `best_path` column, full routing-policy structure tracking, explicit `local_interface`, and `FileParseStatusQuestion` cloud integration (`bf_w3_questions_issues`); and IS-IS L2→L1 leaking with UP/DOWN loop prevention, wide/narrow metrics, `summary-address`, external redistribution, and Cisco IOS multi-process VRF/IPv6 IS-IS (`bf_w3_isis_issues`).
  - **Wave 4 — Low-Ease In-Spirit Extensions (10 issues addressed, 13 deferred out-of-scope):** OpenConfig JSON/YANG ingestion & emission codec (`openconfig_codecs.rs`, `#8027`), VXLAN outer VTEP-to-VTEP underlay reachability/ACL/MTU verification (`evpn.rs`, `#9190`), Junos non-default RIB tables & `rib-groups` leaking (`#3050`), PAN-OS 10.2+ `logical-router` ARE & BGP-redistribution/NAT/IPsec/`ae`-LAG set-syntax (`#10441`, `#8347`), Huawei USG/VRP firewall zones/`security-policy`/`nat-policy`/`nat server` (`#9676`), Nokia SR OS IES/routed-VPLS/VPRN MPLS L3VPN (`#9996`, `#9991`), Check Point GAiA BGP/OSPF/redistribution (`#8708`), and Cumulus EVPN multihoming & multicast (`#7904`).
- Added additive plural `NetworkObjectGroup` builders (`with_prefixes`, `with_ipv6_prefixes`, `with_fqdns`, `with_nested_groups`) to `hier_config_ir`; empty inputs allocate no extras so derived equality is unchanged.

### Changed

- Refreshed and consolidated the `docs/experimental/` architecture, verification, Batfish comparison, and roadmap suite (`prioritized-master-backlog.md`, `forward-parity-and-enterprise-gaps.md`, `roadmap-and-landscape.md`, `sub-2gb-fleet-memory.md`, `priority-one-roadmap.md`, `million-device-scale.md`, `query-engine-and-symmetry.md`, `service-ui-and-mcp.md`, `topology-visualization.md`, `rust-cli.md`, `neutral-compliance-workflows.md`, `architecture/{index,memory-and-data-structures,symbolic-engine-architecture}.md`, `verification/{pci-and-purdue-segmentation,resilience-and-recovery-timing,fidelity-and-oracles,identity-policy-and-security,excess-reachability-and-policy-synthesis,mcdc-scenario-testing-plan}.md`, `batfish-comparison.md`, `mkdocs.yml`): reconciled every architecture and roadmap claim against shipped workspace code (`hier_config_viz`, `hier_config_server`, zero-Leptos `SafeHtml` + Preact/TS `hier_config_ui` Reachability Studio, `336`-bit field-contiguous `HeaderSpace` + `summarize_header_space`, in-memory SoA `BmpStore`, `InterfaceConfig` thin-boxing, single-tier `StubRemoteTemplate`, `FactoredReachabilityEngine`, `P1.1`–`P1.3` foundations, 5 shipped reachability MCP tools, 1-to-1 concrete↔symbolic witness replay, live 3-stage `55.9%`/`88.6%`/`88.8%` scenario floors, multicast/MVPN/BIER/SMET, multi-vendor PBR/FBF, Prisma SD-WAN ION codec, and `120+` questions), added a dedicated **PCI DSS v4.0.1 & Purdue / `IEC 62443` Segmentation Assurance** specification (`pci-and-purdue-segmentation.md` covering unified `ZoneAndConduitPolicy`, 3-tier `CDE`/`Connected-to`/`OOS` scope graph & optimizer, dual-stack/$N-1$ `Req 11.4.5` proofs, stateless-`ACK` masquerade & rule-TTL gates, Purdue `L0–L5` / non-transit `L3.5 IDMZ` / intra-level `cell_id` / `SIS` / `L2.5 IIoT` conduits, dual-homed host bypasses, 7th `Compliance` `VisualGraph` swimlane lens, and Wave 4 `PROFINET`/`GOOSE` EtherTypes, `Modbus`/`CIP`/`S7` function-code DPI, `MRP`/`REP`/`DLR`/`PRP` industrial rings & `SL-T` grading), decomposed Wave 3 resilience & PR blast-radius work into focused sub-items (`3.4A` `SRLG` correlated min-cuts, `3.4B` `RecoverySloPolicy` failover-time chains, `3.4C` `RFC 4264` BGP wedgies, `3.4D` editable `.drawio` & PR blast-radius bot), expanded Wave 4 micro-segmentation (`4.8`/`4.9`) across **Arista EOS `MSS-G`/`MSS-FW`**, **Juniper Junos dual GBP** (`EVPN-VXLAN GBP` & standalone switch-local `micro-segmentation` interface filters with plain-`802.1Q` trunk tag-loss boundary detection), **Cisco `TrustSec`**, and **HPE Aruba `Role`/`UBT`**, added an **Operator Vertical Challenge Matrix & Adoption Playbooks**, and sequenced all capabilities across five execution waves.
- Expanded experimental roadmap and verification documentation (`service-exposure.md`, `branching-and-storage.md`, `query-engine-and-symmetry.md`, `fidelity-and-oracles.md`, `mcdc-scenario-testing-plan.md`, `prioritized-master-backlog.md`) with **Demand-Driven `(Branch, Commit)` Artifact Pull Service ("Working in Reverse")** (`ArtifactBundleRef`, `O(k)` incremental `CommitIndex`, 4-tier goal-directed artifact pull, lazy external Git/S3 commit mounting, and cross-commit `BLAKE3` memoization) and a **6-Pillar Integrated Cross-Layer Testing Architecture** (semantic round-trip invariance `Answer(Q, Raw) == Answer(Q, Emit(Lower(Raw)))`, universal concrete ↔ symbolic witness replay, relational cross-question algebraic laws, PyO3 scenario parity, reason-code provenance assertions, and `cargo-mutants` cross-crate seam gates).
- Modularized `crates/hier_config_questions/tests/declarative_scenarios.rs` (`13,391` lines) into a clean 5-file Cargo test directory (`tests/declarative_scenarios/{main,schema,snapshot,checks_routing,checks_security}.rs`, `5,771` lines) dedicated strictly to pure declarative JSON scenarios (with Schema v2 support for `ignore_filters`, `required_transit_nodes`, `forbidden_transit_nodes`, and `from_optional_src`), relocated all 15 procedural internal-engine/IR/core/API invariant hooks out of `declarative_scenarios` and the 6 JSON files into `crates/hier_config_questions/tests/engine_and_api_invariants.rs`, and updated CI (`rust-scenario-coverage` & `./scripts/build.py scenario-coverage`) to enforce both an honest **`>= 86%`** pure declarative JSON scenario coverage floor (`86.62%` across all 8 Rust crates / `87.63%` across the 6 network-modeling crates) and a **`>= 92%`** combined scenario + invariants floor (`92.05%`).

### Fixed

- Restored workspace loading on the `1.98.1` MSRV toolchain: the workspace `hier_config_server` dependency now disables default features (as `hier_config_ui` requires) and `hier_config_cli` opts into `openapi` explicitly; bumped CI's pinned clippy `LINT_TOOLCHAIN` to `1.100.1` (MSRV stays `1.98.1`) and standardized per-target `clippy::assert_is_empty` allows (test-only via `cfg_attr(test, ...)` in library roots); migrated stale test, example, and `cfg(test)` targets to the compact `hier_config_ir` API (`Arc<RoutingConfig>` + `*_mut()`, `ZonePolicyRule::extras_mut()`, `NetworkObjectGroup` accessors) so `cargo test --workspace` compiles again; repaired broken/private rustdoc intra-doc links for `-D warnings` doc builds; removed a duplicate `UrpfMode` re-export; and split three over-complex dataplane predicates to satisfy decision hygiene.
- Audited all **253** completed Batfish open issues (`233 ✅ Addressed` + `20 ✅ Already Addressed`) end-to-end across CLI parsers, lossless emitters, IR, control-plane/dataplane/symbolic engines, and questions, updating [batfish-open-issues.md](docs/experimental/roadmap/batfish-open-issues.md) with per-issue `Confidence` scores (`88.9%` average: `183` High, `55` Medium, `13` Partial, `2` Low) and explicit `Unaddressed / Audit Note` entries, while directly fixing **39** real deficiencies across all 6 domains:
  - **BGP & Route Policies (12 fixes):** RFC 8326 `GRACEFUL_SHUTDOWN` (`65535:0`) eBGP `local_preference=0` enforcement (`#10557`), FRR `datacenter` `deterministic-med` + `default-originate route-map` (`#10543`, `#5375`), multi-vendor `deterministic-med`/`always-compare-med` CLI wiring (`#10535`), NX-OS BGP `redistribute ospf` (`#6397`), IOS `auto-summary`/`bgp inject-map`/`advertise-map` (`#6072`, `#6301`, `#1836`), and Junos `advertise-peer-as`/`export_active_rib_routes`/`resolution rib`/negated `from policy` (`#10482`, `#7611`, `#4297`, `#5631`).
  - **IGP (11 fixes):** RIP `default-metric` IR/CLI/dataplane (`#936`), EIGRP `k6`/`rib_scale`/`auto_summary` & NX-OS `redistribute bgp` (`#8315`, `#8312`, `#8314`, `#1946`, `#8848`, `#8313`), and IOS/EOS OSPF `default-metric`/`priority`/`non-broadcast`/`max-metric router-lsa` CLI parse & lossless emit (`#6336`, `#6337`, `#6070`, `#6071`).
  - **L2, EVPN, VXLAN & Overlays (5 fixes):** `StpInterfaceConfig.{bpdu_filter,loop_guard,network_port}` (`#5632`), `NeutralInterface.local_proxy_arp` (`#6128`), `EvpnEsiConfig` (`#6303`), `StaticArpEntry` (`#6185`), and Junos `lt-*` `peer_interface` cross-VRF `Layer3Edge` synthesis (`#4850`).
  - **Security, ACLs, NAT & IPv6 (3 fixes):** concrete vs. symbolic `service_object_groups` parity in `firewall.rs` (`#2837`), PAN-OS virtual-wire zone-policy enforcement in `nfv_sdwan.rs` (`#5371`), and FortiOS secondary-IP dataplane test (`#8943`).
  - **Vendor Codecs (4 fixes):** Junos SRX `then permit <modifier>`/`then count` lossless preservation (`#9348`), `apply-groups` MTU precedence (`#3437`), PAN-OS `emit_palo_alto_set` static-route targets/metrics (`#9670`), and F5 `ltm monitor`/`profile`/`persistence` structure tracking (`#3199`).
  - **Questions & Verification (4 fixes):** wired `BidirectionalTracerouteQuestion` to `trace_bidirectional` (`#8904`), `PathConstraints` in `ReachabilityQuestion` (`#5233`), `with_ignore_filters` across traceroute/reachability questions (`#7884`), and `TracerouteQuestion::from_optional_src` (`#2292`).
- Audited all `consumed.mark` / `consumed.mark_subtree` sites across `hier_config_codecs` and fixed 8 silent-drop bugs where unmodeled configuration lines were marked consumed without being stored in `NeutralConfig` or re-emitted by `to_hconfig()`: Cisco IOS-XR IS-IS SR-MPLS/TI-LFA/Flex-Algo/BFD/NSF options & QoS `class-map` match lines (`cisco_xr.rs`), Cisco IOS `ip [local-]proxy-arp`, `snmp trap link-status`, `eigrp stub`, and `redundancy` stanzas (`cisco_ios.rs`), Cisco NX-OS unmodeled `vpc domain` options and global `spanning-tree port type`/`loopguard default` lines (`cisco_nxos.rs`), VXLAN `ingress-replication` (`evpn_topo_codecs.rs`), and Juniper Junos `unit <n> encapsulation vlan-bridge` (`juniper_junos.rs`); updated regression tests to verify lossless round-trip preservation instead of empty residual.
- Eliminated $O(N^2)$ sibling-mapping rebuilds in Cisco IOS `add_acl_sequence_numbers` and `rm_ipv6_acl_sequence_numbers` post-load callbacks (`hier_config_core`), speeding up large Cisco IOS ACL parsing by ~50–100x.

- The v4 docs now match the 4.0.0 release. `all_children()` keeps its name, and `descendants()` does not exist. Install v4 without `--pre`, or pin `'hier-config<4'` to stay on v3. (#318)
- Corrected the 4.0.0 release notes. Wheels are for CPython 3.11-3.14, not 3.10-3.14, and `all_children()` was not renamed. (#318)

## [4.0.0] - 2026-11-25

v4 design decisions, for the record:

- `HConfig.remediation()` stays public (#223): it was deliberately renamed
  from `config_to_get_to()` in #216 as the tree-level primitive;
  `WorkflowRemediation` remains the recommended workflow API and already
  validates driver compatibility (`IncompatibleDriverError`).
- Drivers remain declaratively-configured with sanctioned imperative
  extension points (#222): #220 removed the negation-related override needs.
  The Rust core now resolves
  `idempotent_for()`, `negate_with()`, `sectional_exit()`, and
  `swap_negation()` itself, so those four hooks no longer exist on
  `HConfigDriverBase` and defining one raises `TypeError`. Custom
  `config_preprocessor()` is the fifth rejected override: preprocess text
  explicitly before construction. Stock built-in helpers stay callable. (#302)
- Config trees stay mutable (#224): full immutability would break the
  callback/plugin mutation model for marginal benefit. The remediation
  algorithms are guaranteed (and now tested) not to mutate their input
  configs.

### Added

- `HConfigChild` now supports `<=`, `>` and `>=`. They compare `order_weight`, the
  same as `<`. Before, `<=` and `>=` raised `TypeError`. (#311)

- `NodeComments`, a public set-like view over one node's comments, returned by
  `HConfigChild.comments`. It exposes the full mutable-set API (`add`,
  `discard`, `remove`, `pop`, `update`, `clear`, `copy`, the algebra operators
  and their in-place forms, and the subset/superset/disjoint predicates). (#302)
- `HConfigChildren.append()` accepts `update_mapping` (default `True`) so a
  caller performing a bulk load can defer the per-append mapping refresh. (#302)

- Native behavioral coverage for platform/interface views, tree mutations,
  remediation, workflow caching and structured-format edge cases; enforce
  a 90% Rust-core line coverage floor in CI after the rewrite. (#302)

- `scripts/check_pyo3_advisories.py`, wired into `lint` and `lint-and-test`,
  guards the RUSTSEC-2026-0176 sequence-iterator advisory. It replaces four
  `clippy.toml` `disallowed-methods` entries that could never fire: Clippy
  matches those paths only for inherent associated functions, and `.iter().nth()`
  on a `PyList`/`PyTuple` dispatches through `Iterator`. (#302)
- Lint gates for generated/native stub freshness, `mypy.stubtest`, observed
  return types, and formats-corpus drift. Audited allowlists cover native
  signatures and unobserved return values; stale exemptions fail checks. (#302)

- Workspace Rust formatting, strict Clippy, documentation, MSRV, coverage and
  dependency-policy checks alongside Python gates. (#302)
- Rust core. Parsing, the tree, post-load fixups, and the remediation engine
  are implemented in Rust (`crates/`) and exposed through PyO3 as the
  `_hier_config_rust` extension. There is no pure-Python fallback, so
  hier_config now ships as a compiled wheel rather than a pure-Python one.
  Wheels are published for Linux (x86_64, aarch64), macOS, and Windows on
  CPython 3.11-3.14; other targets build from source and need a Rust
  toolchain. Behavior is covered by a shared JSON case corpus under
  `testdata/cases/` that both the Rust and Python suites execute. Cases preserve
  source-specific rule overrides and constructor selection. See
  [Rust core behavior changes](docs/user/rust-core-changes.md) for the full
  list of differences and
  [Performance & Benchmarks](docs/dev/benchmarks.md) for measurements. (#302)
- Standalone Rust constructors and views for Arista EOS, Aruba AOS-CX,
  Cisco IOS, Cisco NX-OS, Cisco XR and HP ProCurve. Python views now wrap this
  same implementation; the former `testdata/views/` dual-implementation corpus
  was removed, while native and Python boundary tests remain. (#302)
- `core_owned` marks stock preprocessor helpers and built-in post-load
  callbacks already implemented natively. It prevents duplicate callback work,
  but does not dispatch arbitrary Python hooks. (#302)

- Permanent v3 API compatibility (#300). The following v3 names are restored
  as thin delegations to their v4 counterparts, with no
  `DeprecationWarning` and no planned removal: the `get_hconfig*()`
  constructors, `config_to_get_to()`, `dump_simple()`, `cisco_style_text()`,
  `tags_add()`/`tags_remove()`, `use_default_for_negation()`,
  `load_hconfig_v2_options()`, `load_hconfig_v2_tags()`,
  `load_hconfig_v2_options_from_file()`, `HCONFIG_PLATFORM_V2_TO_V3_MAPPING`,
  `hconfig_v2_os_v3_platform_mapper()`, `hconfig_v3_platform_v2_os_mapper()`,
  and the `NegationDefaultWithRule` / `NegationDefaultWhenRule` /
  `NegationSubRule` models together with their `HConfigDriverRules` fields.
  Those fields stay live: passing them to the constructor and appending to them
  afterwards both take effect, so `driver.rules.negate_with.append(...)` — the
  idiom v3's custom-driver docs teach — behaves as it did in v3. Documented in
  `docs/user/v3-compatibility.md`. The `depth` property, the typed exceptions,
  and the completed EOS/NX-OS/XR views remain behavior changes.
- `HConfigDriverRules.all_negation_rules()` resolves the unified `negation`
  list together with the v3 negation fields on every lookup (#300). Nothing is
  folded in at validation, so re-validating a rules model never duplicates
  rules.
- v3-to-v4 integration tests (#300): `tests/integration/v3_scenarios.py`
  mirrors `nautobot_golden_config.models._get_hierconfig_remediation` and runs
  under both major versions. `tests/integration/test_v3_baseline.py` compares
  v4 against a committed v3.7.0 recording on every push, and
  `tests/integration/test_v3_differential.py` (marker `v3_differential`,
  deselected by default) diffs against a live v3 install. Regenerate the
  recording with `./scripts/generate_v3_baseline.py`.
- `notify ecosystem` workflow (`.github/workflows/notify-ecosystem.yml`): on
  release publish, sends a `repository_dispatch` to netdevops/hier-config-ci
  so the downstream app ecosystem (hier-config-gpt, -api, -mcp, -cli) is
  released against the new hier_config version automatically.
- Admin-only `prepare release` workflow (`.github/workflows/prepare-release.yml`):
  run from any branch with a major/minor/patch/alpha/beta/rc bump choice, it bumps
  the version, rotates `CHANGELOG.md` (`scripts/rotate_changelog.py`, skipped
  for prereleases), opens a `chore(release): prepare X.Y.Z` PR, and creates a
  draft GitHub release. The PyPI deploy workflow now triggers on release
  `published` (not `created`) so publishing a draft deploys it.
- `HConfig.future_with_report()` returns the predicted future config together
  with a frozen `FutureReport` listing unresolved negations (negations that
  matched nothing in the running config) and idempotency-tracked negation
  replacements, so change-validation pipelines can assert
  `not report.unresolved_negations` instead of grepping the render for
  `no ` lines (#285).
- Migration guide for v3 → v4 upgrades (`docs/user/migrating-from-v3.md`):
  rename tables for constructors, methods, and utilities, the unified
  negation rule mapping, exception and config-view changes, and behavior
  changes to review.
- `HConfig.future(..., prune_empty_branches=True)` removes sections that a
  change emptied out — matching devices that prune empty stanzas on commit —
  while keeping sections that were already empty (#269).
- Ruckus/Brocade FastIron (ICX) platform driver
  (`Platform.RUCKUS_FASTIRON`), targeting FastIron 08.0.30 (#303).
- `.github/workflows/claude-review.yml`: a GitHub Actions workflow that runs
  the in-repo `hier-config-review` skill against every pull request through
  `anthropics/claude-code-action` and posts the findings as a PR comment. The
  job installs the uv and docs environments first, so the skill's lint,
  test, and `mkdocs build --strict` gates run for real. It is skipped for draft
  and fork pull requests, where `CLAUDE_CODE_OAUTH_TOKEN` is unavailable.
- Aruba AOS-CX platform support (`Platform.ARUBA_AOSCX`): a new driver and
  config view covering AOS-CX's Cisco/EOS-like hierarchical CLI. Because
  `vlan trunk allowed` is additive on AOS-CX rather than declarative, collapsed
  unnamed VLAN headers (`vlan 1,10`) and comma/range trunk lists are split into
  one VLAN per line via `post_load_callbacks`, so remediation adds a missing
  VLAN with `vlan trunk allowed <id>` and removes an extra one with
  `no vlan trunk allowed <id>`. All other sections, including `evpn` and
  `interface vxlan`, are remediated with the standard rule framework. (#289)
- Guidance for AI-assisted contributions: `AGENTS.md` as the canonical
  statement of repo standards, a `hier-config-review` Claude Code skill
  (`.claude/skills/`) that self-reviews a change set against those standards,
  GitHub Copilot review instructions (`.github/copilot-instructions.md`), and
  a pull request template with a self-review checklist (#290).
- Two more Claude Code skills: `hier-config-new-driver` scaffolds in-tree
  platform driver support (characterization checklist, TDD test and driver
  templates, registration and documentation steps), and
  `hier-config-troubleshoot` diagnoses unexpected library behavior via a
  symptom-to-rule table covering negation, idempotency, indentation,
  `DuplicateChildError`, sectional rules, ordering, and `future()` limits
  (#290).
- New developer and maintainer documentation: testing conventions, code style
  and standards, the release process, and CI/infrastructure notes (#290).
- NETCONF `edit-config` remediation rendering (#232):
  `WorkflowRemediation.remediation_netconf_xml()` (and
  `hier_config.formats.hconfig_to_netconf_xml()`) render a remediation
  between `HConfig.from_xml()` trees as a NETCONF payload — deletions become
  `nc:operation="delete"` elements (keyed list entries delete by their key
  leaf, resolved against the running config), additions use the default merge
  operation, and attribute-level changes raise `InvalidConfigError`.
- gNMI-style JSON remediation rendering (#287):
  `WorkflowRemediation.remediation_json()` (and
  `hier_config.formats.hconfig_to_gnmi_json()`) render a remediation between
  `HConfig.from_json()` trees as a gNMI-SetRequest-style structure — added
  and changed values render into an `update` object (modified keyed list
  entries keep their identity leaf), negations become xpath-ish `delete`
  paths with `[key=value]` selectors resolved against the running config,
  and attribute-level changes raise `InvalidConfigError`.

- Structured config ingestion and rendering (#232): `HConfig.from_json()` /
  `HConfig.from_xml()` build config trees from JSON (e.g. OpenConfig) and XML
  (e.g. NETCONF payloads), with OpenConfig-style keyed lists identified via
  `list_keys` (default `("name", "id")`). `HConfig.to_json()` / `to_xml()`
  invert the mapping, so structured configs can be diffed, predicted with
  `future()`, and rendered back in their source format. The format-detection
  error now points at the new constructors. NETCONF `edit-config` operation
  attributes are not yet given remediation semantics.

- Interface view capability mixins (#227): `ConfigViewInterfaceBase` now
  carries only the core interface properties (`name`, `description`,
  `enabled`, `ipv4_interfaces`, `is_loopback`, `is_svi`, `number`,
  `port_number`, `vrf`, plus concrete helpers `ipv4_interface`,
  `is_subinterface`, `parent_name`, `subinterface_number`). Optional
  capabilities moved to new ABC mixins in
  `hier_config.platforms.view_base` — `InterfaceBundleViewMixin`,
  `InterfaceVlanViewMixin` (owns the concrete `dot1q_mode`),
  `InterfaceNACViewMixin`, and `InterfacePhysicalViewMixin` (owns a concrete
  `module_number`) — all exported from the package root. Platform views
  inherit only the mixins they support, and users check capability with
  `isinstance(view, InterfaceVlanViewMixin)` instead of catching
  `NotImplementedError`. `HConfigViewBase.bundle_interface_views` and
  `module_numbers` are now capability-aware.
- Completed the Arista EOS, Cisco NX-OS, and Cisco IOS XR config views (#230):
  all three now implement the full core interface property set plus the VLAN
  and bundle mixins (EOS/NX-OS switchport, trunk, and channel-group parsing;
  XR `encapsulation dot1q`, `ipv4 address x.x.x.x/nn | x.x.x.x y.y.y.y`, and
  `Bundle-Ether`/`bundle id <N>` parsing), along with the root view
  properties `interface_names_mentioned`, `ipv4_default_gw`, `location`,
  `stack_members`, and `vlans`.
- Cisco IOS `bundle_member_interfaces` and HP ProCurve `bundle_id` are now
  implemented (previously `NotImplementedError` stubs) (#230).

- Driver registration system (#226): `register_driver()`, `unregister_driver()`,
  and `get_registered_platforms()`. Custom platforms are registered by string
  name (case-insensitive) and work anywhere a `Platform` is accepted; built-in
  drivers can be overridden and later restored. `HConfigDriverBase` and
  `HConfigDriverRules` are now exported as public API.
- View registration follows driver registration (#187, #229): drivers declare
  their view via the `view_class` attribute, `get_hconfig_view()` resolves it
  from the driver, and registered custom drivers get views without extra
  wiring.
- `HConfig.from_text()`, `HConfig.from_lines()`, and `HConfig.from_dump()`
  classmethod constructors (#218).
- `remediation_transform_callbacks` on `HConfigDriverRules` (#180): drivers can
  transform the remediation config after diff computation, before it is
  returned by `WorkflowRemediation.remediation_config`.
- `RemediationPlugin` ABC (`hier_config.plugins`) and a `plugins` parameter on
  `WorkflowRemediation` (#181): users can package custom remediation
  transforms outside hier_config and apply them per workflow.
- Root-level duplicate children (#215): a `ParentAllowsDuplicateChildRule`
  with empty `match_rules` now applies to the root `HConfig`.
- `NegationRule` validates its per-strategy fields at construction time:
  `REPLACE` requires `use` and `REGEX_SUB` requires `search` (#220).
- Structured config format detection (#232): `HConfig.from_text()` rejects XML
  and JSON input with a clear `InvalidConfigError`; set-style configs remain
  natively supported via the JunOS, VyOS, and Nokia SRL driver preprocessors.
- Custom exception hierarchy: `HierConfigError` base, `DriverNotFoundError`,
  `InvalidConfigError`, `IncompatibleDriverError` (#219). `DuplicateChildError`
  reparented under `HierConfigError`.

### Changed

- `HConfigChild.comments` is now a live view over the node's comments rather
  than a detached copy. Mutating the returned object — `child.comments.add(…)`
  — now updates the configuration, where previously the change was silently
  discarded. Code that relied on the copy semantics should take an explicit
  snapshot with `set(child.comments)`. (#302)
- `HConfig` and `WorkflowRemediation` accept and ignore extra positional and
  keyword arguments in their native constructors. A subclass declaring its own
  `__init__` with additional parameters previously raised `TypeError`, because
  the native `__new__` runs first and received the subclass's arguments. (#302)
- `HConfigChildren.__contains__` returns `False` for a non-`str` operand
  instead of raising `TypeError`, matching how the built-in containers behave
  and how the v3 pure-Python implementation behaved. (#302)
- `HConfig.__reduce__` now carries per-node `facts`, `instances` and
  `order_weight` alongside the driver and dump, so a round-trip through
  `pickle`/`copy` preserves state that the dump alone does not capture. The
  tuple's payload shape has changed; anything that unpacked it directly must be
  updated. `HConfigChild` and `WorkflowRemediation` are now picklable too, which
  they previously were not. (#302)
- `HConfig.dump()` reports the recursive union of a node's tags, so a tag set on
  a section now appears on the dumped lines beneath it. Previously only tags
  applied directly to a line were emitted. Each emitted `DumpLine` has an isolated,
  mutable `__pydantic_fields_set__` to support `model_copy(update=...)` in
  Pydantic v2. (#302)

- Junos negation of a line that starts with neither `set ` nor `delete ` now
  raises instead of emitting the line as its own negation, restoring parity with
  the v3 pure-Python driver; this withdraws 54 native-only netconf/gnmi
  remediation cases whose recorded output omitted `nc:operation="delete"` (#302)
- Post-load callbacks now always run in the order the driver declared them. The
  Rust core applies its built-in callbacks during the parse, so a custom driver
  that inserted a callback *ahead* of a stock one saw it run last. The core's
  pass is now suppressed whenever the declared order would not be preserved,
  and the whole list runs in Python instead. Appending to the stock list — the
  usual case — still takes the core's fast path. (#302)
- `DuplicateChildError`'s message now renders the duplicate path as a JSON-style
  list instead of a Python tuple repr, because the message comes from the Rust
  core's `Display` implementation: `Found a duplicate section: ["hostname r1"]`
  rather than `Found a duplicate section: ('hostname r1',)`. Code that matches
  on the message text needs updating; the leading text is unchanged. (#302)
- `HConfig.from_xml()` accepts only `str`. Passing `bytes` now raises
  `TypeError` instead of being decoded, so decode XML read in binary mode
  before handing it to the constructor. (#302)
- Generate one packaged native type stub from current PyO3 binding metadata
  and documentation instead of recovering signatures from the v3.7 Git
  baseline. Remove duplicate facade/native stubs and repository-only stub
  search paths; preserve public Python re-exports and legacy native imports.
  Validate wheel-installed types with positive and negative consumer checks.
  The generated stub orders classes so every base precedes its subclasses,
  and marks C-slot parameters positional-only, so astroid-backed and
  signature-based checkers analyze it correctly. (#302)

- Regex compatibility is context-dependent: capture-producing rule patterns
  reject syntax outside the Rust `regex` subset with contextual errors;
  matching-only rules retain bounded richer-pattern fallback. Python
  replacement-template support is not complete Python pattern parity. (#302)
- Native config views replace the Python view implementation. Existing class
  names and `HConfigViewBase` / `ConfigViewInterfaceBase` aliases remain;
  capability `isinstance()` checks use native data rather than Python mixin
  implementations. Built-in device-view subclass customization remains
  supported; Generic custom views, direct interface-view/subclass construction,
  and former capability-mixin `issubclass()` relationships are not. (#302)
- **Breaking view values:** IOS/AOS-CX NAC client limits and EOS/NX-OS/XR
  module numbers return `None` instead of raising; ProCurve non-trunk bundle
  members return `()`; IOS automatic speed returns `None`.
  `InterfaceDuplex.value` is `"auto"`/`"full"`/`"half"` rather than numeric
  strings. Unknown IOS NAC host modes return `None`. Migrate exception handlers
  and serialized values. (#302)
- Structured JSON/XML ingestion/rendering and NETCONF/gNMI output now execute
  in `hier_config_core::formats`, shared with standalone Rust and guarded by
  independent IOS/EOS format references and native Junos regression snapshots.
  `InvalidConfigError` is native but retains its
  documented import from `hier_config.exceptions`. (#302)
- `WorkflowRemediation` lazily caches remediation and rollback natively.
  Its input properties are read-only; construct a new workflow to replace
  inputs. Config trees themselves remain mutable. (#302)
- Native parser/diff contexts, transactional constructors, platform-local
  `PlatformOps`, stack-based traversals and root node counts replace Python
  internals. `len(config)` counts descendants without creating Python handles;
  merge, tag filtering, and structured workflows work in standalone Rust. (#302)
- `platform: ClassVar[Platform]` selects native operations for custom drivers;
  drivers without a selector use Generic operations. Python rule data,
  prefixes and callbacks remain extension points; custom preprocessing must
  happen explicitly before `HConfig.from_text()`. Invalid explicit selectors
  raise `ValueError`, rather than selecting a vendor from a class name. (#302)
- PyYAML is optional via `hier-config[yaml]`. The only required Python runtime
  dependency is pydantic; YAML calls without the extra raise an actionable
  `ImportError`, while rule dictionaries and ordinary config parsing work. (#302)
- Migrated packaging and dependency management from Poetry to uv, and build
  backend to maturin for native PyO3 extension compilation. Package metadata
  uses PEP 621 `[project]`, development dependencies use PEP 735
  `[dependency-groups]`, and the build backend is `maturin`. Lockfiles are
  `uv.lock` and `Cargo.lock`; `poetry.lock` was removed. GitHub Actions
  build native artifacts with maturin-action.
  Package metadata carries the README as its long description and an SPDX
  `License-Expression: MIT` (`license-files = ["LICENSE"]`); the setuptools-only
  `MANIFEST.in` was removed, and the unmaintained `pytest-runner` dev dependency
  was dropped. Contributors need a Rust toolchain and must compile via
  `uv run --no-sync maturin develop --release --locked` before running
  Python tests, using `uv run --no-sync` afterward to avoid replacing the fresh
  extension with a cached wheel. The uv migration originated upstream (#301); native
  packaging and release-artifact updates ship with this rewrite. (#302)
- Bulk traversals use native-backed handles rather than interned Python
  objects. Audit `is`/`id()` assumptions and method-specific iterable/iterator
  contracts; see the [migration guide](docs/user/rust-core-changes.md). (#302)
- `HConfig.from_dump()` runs a driver's remediation-transform callbacks after
  the tree is fully built rather than incrementally during the load, so a
  callback observes the complete config. Callbacks that relied on seeing a
  partially-loaded tree will behave differently. (#302)
- Restructured the documentation into User, Administrator, and Developer
  guides (`docs/user/`, `docs/admin/`, `docs/dev/`) with a rewritten landing
  page, new pages for loading configurations and remediation workflows, and
  content refreshed for the v4 API.
- Old readthedocs.io URLs (both the original flat layout and the 3.7 `user/`
  layout) keep working via the mkdocs-redirects plugin; CLAUDE.md was slimmed
  to an overlay that imports `AGENTS.md` (#290).
- Built-in driver post-load callbacks are now public functions exported from
  their driver modules (e.g. `remove_ipv4_acl_remarks` in
  `hier_config.platforms.cisco_ios.driver`), so a built-in callback can be
  removed by identity with `rules.post_load_callbacks.remove(...)` (#286).
- The driver registry is keyed internally on canonical uppercase platform
  names; `Platform` members are converted via their names at the boundary, so
  a member and its name are fully interchangeable in `register_driver`,
  `unregister_driver`, and `get_hconfig_driver`. `get_registered_platforms()`
  returns `Platform` members for enum-known names and uppercase strings for
  custom names (#284).
- Shared interface-view logic hoisted out of the five platform view files into
  concrete defaults on `ConfigViewInterfaceBase`, the capability mixins
  (parameterized by `_bundle_membership_prefix` / `_encapsulation_prefix`
  hooks), `HConfigViewBase`, and a new `parse_ipv4_interface()` helper in
  `hier_config.platforms.functions` — removing ~390 duplicated lines (#227).
- `WorkflowRemediation(plugins=...)` accepts any `Callable[[HConfig], None]`;
  `RemediationPlugin` instances are now callable (#181).
- The structured-format guard (#232) also covers the raw-`str` form of
  `HConfig.from_lines()`, inspects only a bounded prefix of the input, and
  `from_lines()`/`from_dump()` no longer route empty-tree construction through
  the full text-parsing pipeline.
- `HConfig` calls the `tree_algorithms` functions directly; the pass-through
  delegation shims on `HConfigBase` were removed (#217).
- Negation rules are unified into a single `NegationRule` model with a
  `NegationStrategy` enum — `REPLACE` (was `negate_with`), `DEFAULT` (was
  `negation_default_when`), and `REGEX_SUB` (was `negation_sub`) — in one
  ordered `negation` list on `HConfigDriverRules`; first matching rule wins
  (#220). `load_driver_rules()` still accepts the v2 dict keys, and the three
  v3 fields remain live on `HConfigDriverRules` (#300).
- Tree algorithms (difference, remediation, future, with_tags) extracted from
  `HConfigBase` into `hier_config.tree_algorithms` as standalone functions;
  `HConfigBase` retains thin delegating methods (#217).
- `_load_from_string_lines()` refactored into a stateful `_ConfigTextLoader`
  parser class with focused banner/normalize/hierarchy methods (#186).
- Remediation right pass no longer allocates a probe `HConfigChild` for matched
  leaf lines, where the delta subtree is provably empty. Speeds up remediation
  of mostly-identical configs by ~30% and resolves the long-standing TODO in
  `_remediation_right()` (#191).
- `HConfigBase.__len__()` now counts descendants with a generator instead of
  materializing a tuple of every node, avoiding a large temporary allocation on
  big configuration trees (#188).
- `dot1q_mode_from_vlans()` is now a concrete static method on `HConfigViewBase`
  implementing the same semantics as `ConfigViewInterfaceBase.dot1q_mode`
  (`tagged_all` → `TAGGED_ALL`, tagged VLANs → `TAGGED`, untagged only →
  `ACCESS`); the per-platform `NotImplementedError` stubs were removed (#228).
- Changed `style` parameter on `indented_text()` and `RemediationReporter.to_text()` from `str` to `Literal["without_comments", "merged", "with_comments"]` via new `TextStyle` type alias (#189).
- Renamed `load_hconfig_v2_options` to `load_driver_rules`; the v3 name is retained (#221).
- Renamed `load_hconfig_v2_tags` to `load_tag_rules`; the v3 name is retained (#221).
- Renamed `tags_add()`/`tags_remove()` to `add_tags()`/`remove_tags()`; the v3 names are retained (#216).
- Renamed `cisco_style_text()` to `indented_text()`; the v3 name is retained (#216).
- Renamed `dump_simple()` to `to_lines()`; the v3 name is retained (#216).
- Renamed `config_to_get_to()` to `remediation()`; the v3 name is retained (#216).
- Converted `depth()` method to `depth` property (#216). This is the one rename with no compatibility alias; call sites must drop the parentheses.

### Removed

- Support for Python 3.10, which reaches end of life in October 2026. The
  minimum supported version is now Python 3.11: `requires-python` is
  `>=3.11`, the `abi3` wheel baseline moved from `abi3-py310` to
  `abi3-py311`, ruff targets `py311`, and the CI matrix covers
  CPython 3.11-3.14. (#302)
- `HConfigDriverBase.idempotent_for()`, `negate_with()`, `sectional_exit()`,
  and `swap_negation()` plus their private helpers. Defining these overrides
  raises `TypeError`; use rule data and prefixes instead. There is no
  `core_owned` escape hatch for these four hooks. (#302)
- Custom `config_preprocessor()` driver overrides, the fifth removed hook,
  now raise `TypeError` in `__init_subclass__` rather than being silently
  ignored. Move preprocessing to an explicit call before `HConfig.from_text()`;
  this runs before constructor substitutions. Marked stock built-in methods
  remain callable helpers, not override dispatch points. (#302)
- Direct `HConfigChildren()` construction, `HConfigChild.instantiate_child()`,
  and the six `tree_algorithms` functions. Use parent `add_child()`/`children`
  and the public `HConfig` algorithms; see the
  [migration table](docs/user/rust-core-changes.md#removed-helpers). (#302)
- The Python config-text loader. `HConfig.from_text()` and `from_lines()` now
  parse in the core; the Python parsing path they replaced is gone. This is
  internal, but a subclass that overrode a loader helper no longer has an
  effect. (#302)

Every name previously listed under this heading — `get_hconfig()`,
`get_hconfig_fast_load()`, `get_hconfig_from_dump()`,
`get_hconfig_fast_generic_load()`, `HConfigChild.use_default_for_negation()`,
the three v3 negation rule models and their `HConfigDriverRules` fields,
`HCONFIG_PLATFORM_V2_TO_V3_MAPPING`, `hconfig_v2_os_v3_platform_mapper()`,
`hconfig_v3_platform_v2_os_mapper()`, and `load_hconfig_v2_options_from_file()`
— is retained as a permanent, supported compatibility surface (#300). See the
`### Added` entry above.

### Fixed

- The release workflow now builds the Linux aarch64 wheel on a native arm64
  runner. Cross-compilation used an image whose toolchain is GCC 4.8.5, which
  cannot compile the bundled mimalloc allocator, so the v4.0.0b4 release
  published no artifacts at all. (#307)

- Two CI checks no longer fail at random. `test_add_shallow_copy_of` keeps its
  source root alive. The performance gate times fast operations in batches, and
  its ceilings come from 10 runs on the current CI runners. (#311)

- The prepare-release workflow can read the project version again. The Cargo
  version is now `4.0.0-beta.4`; the package version stays `4.0.0b4`. (#312)

- `HConfig` no longer holds a strong reference back to itself through its child
  nodes, so a discarded configuration is reclaimed by reference counting instead
  of waiting for the cyclic garbage collector. The back-reference is now a weak
  reference, and `HConfig` participates in GC traversal. (#302)
- Parsing a configuration nested more deeply than the tree's depth limit now
  raises `RecursionError` instead of exhausting the stack. The same limit guards
  the XML reader. (#302)

- A sectional-exiting rule that explicitly declares `exit_text = "exit"` now
  resolves through the platform's default exit token instead of being emitted
  verbatim, so Huawei VRP renders `quit`. This matches v3, which applies the
  Huawei mapping after the rule lookup returns. Other platforms and any other
  `exit_text`, including the empty string, are unchanged. (#302)
- `module_numbers` now includes module `0`, so an IOS `GigabitEthernet0/0`
  reports `[0]` where it previously reported `[]`. Interfaces on a device's
  first module are no longer silently dropped from the module list. (#302)
- Unblock CI: allow the permissive `CC0-1.0` and `Unicode-DFS-2016` licences
  and ignore the six unmaintained `unic-*` RustSec advisories, all of which
  reach us only through `pyo3-stub-gen`'s build-time `rustpython-parser` and
  never ship in the wheel; disable the uv cache in the `python-tests` jobs,
  which install with pip and so never populate it. (#302)
- Stop stub generation and its tests from requiring git history, so
  `pytest tests/` passes in the shallow clones used by the `python-tests`
  CI jobs. (#302)
- Preserve optional regex capture positions in idempotency keys and ignore
  nonsemantic child bookkeeping when deciding whether a sectional overwrite is
  needed, matching the original Python remediation behavior. (#302)
- Preserve arena handle generations when clearing trees, count only reachable
  descendants, restore indexed child-replacement semantics, and reject invalid
  move/copy/replacement handles before mutating the tree. Tag filtering retains
  custom drivers; unused-object discovery scopes names per rule and reports
  missing named regex captures instead of silently hiding objects. (#302)
- Restore native view parity for separator whitespace in interface descriptions,
  VLAN names and SNMP locations, and prevent VLAN zero from implying access mode
  or entering the inferred VLAN inventory. (#302)
- Restore Python structured-format parity after the Rust rewrite: empty
  `list_keys` uses the default identity keys, malformed XML outside the document
  element is rejected, and XML/NETCONF rendering preserves element and attribute
  namespaces instead of emitting invalid Clark-notation tags. (#302)
- Native substitutions preserve Python replacement escapes and capture
  references; negation `REGEX_SUB` replaces all matches. Regex caches are
  bounded and regex-set cache keys no longer collide. Fallible Rust `try_*`
  APIs expose invalid dynamic-rule errors without convenience-wrapper panics. (#302)
- Format-reference provenance now separates fingerprinted pure-Python
  IOS/EOS/error expectations from frozen native Junos regression snapshots.
  Drift checks preserve both sets without silently regenerating the oracle
  from the implementation under test. (#302)
- Corpus provenance for NX-OS console negation and XR template indentation:
  carry NX-OS's original injected negation rules, both cases' lines-loader
  selection, and exact source-test references in metadata. Expected outputs
  are unchanged; this corrects setup rather than redefining stock platform
  behavior or declaring intentional divergences. (#302)
- Restored iterator contracts for `get_children()`, `get_children_deep()`,
  `lineage()`, `path`, and `unified_diff()`; sorted traversals retain tuples.
  Deleted node methods/properties and child containers raise catchable
  `ValueError`. String `remove_tags()` raises `KeyError` on a missing leaf tag
  (possibly after earlier mutations); iterable input ignores absent tags. (#302)
- Retained native interface views raise `ValueError` on node-backed
  access after deletion, instead of native panics or empty values. (#302)
- `deepcopy()` releases native locks before Python metadata hooks and uses
  the memo dictionary to preserve cycles and shared references. (#302)
- JSON/XML duplicate list identities raise `DuplicateChildError` without
  flattening it into `InvalidConfigError` at the Python boundary. (#302)
- Native keyword signatures match the stubs (`tag` and `match_rules`), and
  the `poe` annotation includes `None`. Published wheels include synchronized
  native `.pyi` metadata for IDEs and type checkers. (#302)
- `future()` falls back to the source platform's idempotency rules when a
  change tree is Generic, preventing duplicate valued commands. (#302)
- Documentation gap sweep: repaired doc examples that no longer ran or showed
  wrong output (getting-started fixture path, tags filtering, the custom ACL
  remediation `delete()` idiom, config-view and hierarchical-JunOS outputs);
  removed the stale prerelease pin from the install page and added `--pre` to
  the README install; propagated Aruba AOS-CX into the architecture and
  config-view docs; documented the built-in post-load callbacks, the formats
  module, `future_with_report()`, and the view data models in the API
  reference and glossary; corrected agent instruction files (branching
  strategy in `AGENTS.md`, the `HConfigDriverRules` mutable-list carve-out,
  review-skill diff base, registry key format, CI Python matrix) and the
  benchmarks per-file lint-ignore path (#297).
- Registering a driver under a `Platform` member's *value* string (e.g. `"3"`,
  the value of `Platform.CISCO_IOS`) no longer silently overwrites that
  platform's built-in registry entry, and value strings no longer resolve in
  platform lookups — platforms are identified by name (#284).
- `future()` negation edge cases (#269): a negation whose positive form exists
  in the running config now removes it without surviving as a literal `no ...`
  child (evaluated before the idempotency rules, which can match the negation
  line itself); shorthand negations (`no description`) remove the valued lines
  they match, as devices do. Negations matching nothing are still kept as a
  did-not-apply-cleanly signal, and idempotency-tracked negated forms (e.g.
  IOS `no logging console`) still replace their counterpart and persist.
- XML ingestion keys an element whenever an identifying `list_keys` child
  exists, not only when the tag repeats among siblings, so configs with
  different list-entry counts diff surgically instead of deleting and
  re-adding surviving entries (#232).
- `port_number` no longer raises `ValueError` on slash-less interface names
  such as `Port-channel10`, `port-channel10`, `Bundle-Ether10`, and `Trk1`;
  it now derives from the letter-stripped `number` property on all platform
  views (IOS, EOS, NX-OS, XR, ProCurve).
- Fortinet FortiOS: hardened `swap_negation()` and `idempotent_for()` against
  `IndexError` on degenerate single-word commands, and documented that dropping
  parameters when negating (`set description "Port 1"` → `unset description`) is
  intentional FortiOS semantics (#225).

---

## [3.6.2] - 2026-07-13

### Fixed

- Cisco IOS-XR: the `indent_adjust` rule no longer misfires on the
  `template data timeout` and `template options timeout` leaves inside a
  `flow exporter-map` version block. Because no `end-template` follows these
  leaves, the parser previously nested every subsequent configuration line
  under them, silently collapsing the tree. Follow-up to #205 (#268).

---

## [3.6.1] - 2026-07-04

### Added

- Nokia SRL platform driver (`Platform.NOKIA_SRL`) (#245)

### Changed

- Renovate bot configuration (`.github/renovate.json`) to automate Poetry and
  GitHub Actions dependency updates, with weekly lock-file maintenance, grouped
  non-major updates, and immediate vulnerability alerts.

### Fixed

- Huawei VRP: parsing configs with multiple `peer-public-key` blocks no longer
  raises `DuplicateChildError`. The closing `peer-public-key end` line (printed
  at the same indent as the opening `rsa/dsa/ecc peer-public-key ...` line) is
  now nested under its opener via an `IndentAdjustRule` (#266).

- Collapsed VLAN lines can produce a destructive `no vlan x,y` remediation in Cisco IOS (#264, #265).

---

## [3.6.0] - 2026-03-26

### Added

- `TextStyle` type alias (`Literal["without_comments", "merged", "with_comments"]`) for
  the `style` parameter on `HConfigChild.cisco_style_text()` and
  `RemediationReporter.to_text()`, replacing the unconstrained `str` type (#189).

- Performance benchmarks for parsing, remediation, and iteration (#202).
  Skipped by default; run with `poetry run pytest -m benchmark -v -s`.

- Added support for Huawei VRP with a new driver and test suite (#238).

### Fixed

- `DuplicateChildError` raised when parsing IOS-XR configs with indented `!` section
  separators (e.g., ` !`, `  !`). The `per_line_sub` regex was changed from `^!\s*$`
  to `^\s*!\s*$` so bare `!` lines at any indentation level are stripped, restoring
  v3.4.2 behavior (#231).

- `__hash__` and `__eq__` inconsistency in `HConfigChild`: `__hash__` included
  `new_in_config` and `order_weight` but `__eq__` excluded them, and `__eq__` checked
  `tags` but `__hash__` did not, violating the Python invariant that `a == b` implies
  `hash(a) == hash(b)`. Both methods now use the same fields: `text`, `tags`, and
  `children` (#185).

---

## [3.5.0] - 2026-03-19

### Added

- Unused object detection framework: `UnusedObjectRule`, `ReferenceLocation` models,
  and `unused_objects()` method on `HConfig`. Not enabled in any driver by default —
  must be explicitly configured via driver extension or `load_hconfig_v2_options` (#15).
- IOS-XR comment preservation: `!` comment lines inside sections are now attached to
  the next sibling's `comments` set instead of being stripped. Top-level `!` delimiters
  and `#` comments are still removed (#30).
- Negation regex substitution: `NegationSubRule` model and `negation_sub` step in
  `negate()` for platform-specific negation transformations such as truncating
  SNMP user removal commands (#101).
- `unused_objects` and `negation_sub` processing in `load_hconfig_v2_options`.
- `post_load_callbacks` now run in `get_hconfig_fast_load` for consistency with
  `get_hconfig`.
- Idempotent command tests and improved `IdempotentCommandsRule` docstring (#61).
- `exit_text_parent_level` on `SectionalExitingRule` for IOS-XR `end-*` exit text
  rendered at parent indentation level (#130).
- `CLAUDE.md` for Claude Code guidance.

### Fixed

- IOS-XR: `DuplicateChildError` when parsing configs with multiple `group`
  blocks (#209).
- IOS-XR: Three tests updated for `exit_text_parent_level` indentation change.
- `pyproject.toml`: Closed author email brackets, removed duplicate pylint
  extension, fixed "Coverred" typos (#190).

---

## [3.4.3] - 2026-03-19

### Fixed

- IOS-XR: `DuplicateChildError` when parsing configs with multiple `group`
  blocks. Added `SectionalExitingRule` for `group` → `end-group` and a
  `PerLineSubRule` to indent `end-group` so it is treated as a section
  terminator rather than a standalone root-level child (issue #209).

---

## [3.4.2] - 2026-03-17

### Fixed

- IOS-XR: `DuplicateChildError` on nested `if/endif` blocks inside `route-policy`
  sections. Added a `parent_allows_duplicate_child` rule at depth 2
  (`route-policy` -> `if`) so duplicate `endif` children are permitted (issue #206).
- IOS-XR: `indent_adjust` rule for `template` incorrectly triggered on
  `template timeout` leaf parameters inside `flow exporter-map` blocks, corrupting
  indentation for all subsequent top-level sections. Narrowed the start expression
  with a negative lookahead (`(?!\s+timeout)`) to exclude leaf uses (issue #205).

---

## [3.4.1] - 2026-01-28

### Added

- `negation_negate_with` support in `load_hconfig_v2_options` utility, allowing
  v2-style option dictionaries to express custom negation strings when migrating
  to v3 drivers (issue #182).

### Changed

- Updated `poetry.lock` to resolve dependency version pins.

---

## [3.4.0] - 2026-01-10

### Added

- **Structural idempotency matching** — `_future()` now derives an identity key
  from a command's full lineage before comparing it against idempotency rules.
  This prevents unrelated lines that share a common prefix (e.g. distinct BGP
  neighbour descriptions) from being collapsed into a single entry during
  `future()` predictions.
- Fortinet FortiOS driver documentation.

### Fixed

- BGP neighbour descriptions with different peer addresses no longer merge into
  one entry when `future()` is called.
- Resolved issue #169.

### Changed

- Internal type annotations updated to PEP 604 union syntax (`X | Y`).

---

## [3.3.0] - 2025-11-05

### Added

- **Config view abstraction** — new `HConfigViewBase` and `ConfigViewInterfaceBase`
  abstract classes providing a structured, typed API over configuration trees
  without modifying the underlying `HConfig` objects.
- Platform-specific view implementations for Cisco IOS, Cisco NX-OS, Cisco IOS XR,
  Arista EOS, and HP ProCurve.

---

## [3.2.2] - 2025-01-14

### Changed

- Removed `snmp-server community` from built-in driver idempotency rules to
  avoid unintended matching across platforms.
- Linting and type annotation cleanup.

---

## [3.2.1] - 2024-12-19

### Fixed

- Corrected an incorrect parent assignment when building a delta subtree during
  `config_to_get_to()`, which could cause child nodes to appear under the wrong
  parent in the remediation output.

### Changed

- Updated `poetry.lock`.

---

## [3.2.0] - 2024-12-18

### Added

- **`RemediationReporter`** — aggregates remediation configs from multiple devices,
  exposing summary statistics, tag-based filtering, and JSON/CSV export (issue #34).

---

## [3.1.1] - 2024-12-11

### Added

- `py.typed` marker file, enabling downstream packages to perform PEP 561
  type-checking against hier_config without additional configuration.

---

## [3.1.0] - 2024-12-09

### Added

- `fast_load` utility for high-performance bulk config loading.
- `get_hconfig_from_dump` — reconstruct an `HConfig` tree from a serialised
  `Dump` object, enabling round-trip serialisation.
- HP ProCurve (Aruba AOSS) driver with post-load callbacks that normalise VLAN
  membership and port-access range expansion.
- HP Comware5 driver with `undo` negation prefix.

---

## [3.0.0] - 2024-11-18

### Breaking Changes

- **`Host` class removed.** The `Host` class that existed in v2 has been deleted.
  Use `get_hconfig(platform, config_text)` and `get_hconfig_driver(platform)`
  instead.
- **Driver system introduced.** OS-specific behaviour is now encoded in typed
  Pydantic driver classes (`HConfigDriverBase` subclasses) rather than plain
  dictionaries.  Each platform has a dedicated module under
  `hier_config/platforms/`.
- **Pydantic v2.** All internal models use Pydantic v2 (`model_config`,
  `ConfigDict`, etc.).  Third-party code that accessed internal model fields
  directly may need updating.
- **`options` / `hconfig_options` dictionaries removed.** Use driver classes
  with `HConfigDriverRules` instead.

### Added

- `get_hconfig(platform, text)` — primary constructor function.
- `get_hconfig_driver(platform)` — retrieve a standalone driver instance.
- `hier_config.utils` — migration helpers including `load_hconfig_v2_options`
  to convert v2 option dicts to v3 driver rule objects.
- `WorkflowRemediation` — replaces the old `Host`-level remediation API.
- Fortinet FortiOS driver.
- Juniper JunOS driver (experimental, set/delete syntax).
- VyOS driver (experimental, set/delete syntax).
- `Platform` enum for type-safe platform selection.

### Changed

- All rule definitions now use immutable Pydantic models (`MatchRule`,
  `SectionalExitingRule`, `IdempotentCommandsRule`, etc.).
- `HConfig` and `HConfigChild` now use `__slots__` for lower memory overhead.

---

[Unreleased]: https://github.com/netdevops/hier_config/compare/v4.0.0...HEAD
[4.0.0]: https://github.com/netdevops/hier_config/compare/v3.7.1...v4.0.0
[3.6.0]: https://github.com/netdevops/hier_config/compare/v3.5.1...v3.6.0
[3.5.1]: https://github.com/netdevops/hier_config/compare/v3.5.0...v3.5.1
[3.5.0]: https://github.com/netdevops/hier_config/compare/v3.4.3...v3.5.0
[3.4.3]: https://github.com/netdevops/hier_config/compare/v3.4.2...v3.4.3
[3.4.2]: https://github.com/netdevops/hier_config/compare/v3.4.1...v3.4.2
[3.4.1]: https://github.com/netdevops/hier_config/compare/v3.4.0...v3.4.1
[3.4.0]: https://github.com/netdevops/hier_config/compare/v3.3.0...v3.4.0
[3.3.0]: https://github.com/netdevops/hier_config/compare/v3.2.2...v3.3.0
[3.2.2]: https://github.com/netdevops/hier_config/compare/v3.2.1...v3.2.2
[3.2.1]: https://github.com/netdevops/hier_config/compare/v3.2.0...v3.2.1
[3.2.0]: https://github.com/netdevops/hier_config/compare/v3.1.1...v3.2.0
[3.1.1]: https://github.com/netdevops/hier_config/compare/v3.1.0...v3.1.1
[3.1.0]: https://github.com/netdevops/hier_config/compare/v3.0.0...v3.1.0
[3.0.0]: https://github.com/netdevops/hier_config/compare/v2.x.x...v3.0.0
