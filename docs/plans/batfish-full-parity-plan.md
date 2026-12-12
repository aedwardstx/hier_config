# Full Batfish Question Suite, Minesweeper, Grammar Tests, EIGRP & RIP Parity Plan

## Objective

Close the remaining Batfish verification, control-plane, symbolic route-policy (`minesweeper`), and grammar-test parity gaps across the layered Rust workspace (`hier_config_{ir,codecs,topology,dataplane,questions,batfish_compat}` + thin PyO3 FFI in `hier_config_py`) while strictly preserving:

1. **Zero edits to `crates/hier_config_core`** (`git diff --stat 56dd2ef0..HEAD -- crates/hier_config_core` must remain empty).
2. **`#![forbid(unsafe_code)]`** across all pure-Rust crates (no Z3/SMT native JNI dependencies).
3. **Zero performance regression on unconfigured protocols** (`ActiveProtocolFlags` short-circuiting so snapshots without EIGRP/RIP pay zero overhead).
4. **Thin PyO3 FFI veneer only** (`pydantic` remains the sole Python runtime dependency).
5. **Quality gates:** `cargo fmt --check`, strict pedantic `cargo clippy -D warnings`, `>=90%` Rust line coverage, `>=95%` Python coverage, `mkdocs build --strict`, and strict RFC 5737/3849 test IPs in offline tests.

---

## Phased Execution Architecture (Parallel Swarm Workstreams)

### Phase 1 — EIGRP & RIP Routing Protocols (`feat-eigrp-rip`)
- **`hier_config_ir/src/eigrp_rip.rs`:** `EigrpKValues`, `EigrpNetwork`, `EigrpInterfaceConfig`, `EigrpProcess` (internal AD `90`, external AD `170`), `RipProcess` (version 2, AD `120`), attached to `NeutralConfig`.
- **`hier_config_codecs/src/eigrp_rip_codecs.rs`:** Lossless Cisco IOS / NX-OS / Arista EOS lowering and canonical emission for `router eigrp <asn>`, `router rip`, `bandwidth`, and `delay`.
- **`hier_config_dataplane/src/eigrp_rip.rs`:** `RouteProtocol::{EigrpInternal, EigrpExternal, Rip}`, EIGRP adjacency matching (AS + K-values + non-passive + same VRF), DUAL composite metric propagation (`256 * (10^7 / min_bw + sum_delay)`), RIP Bellman-Ford hop-count (`1..=15`, `16` = infinity, split horizon), gated behind `ActiveProtocolFlags`.
- **`hier_config_questions/src/eigrp_rip.rs`:** `EigrpEdgesQuestion` (`eigrpEdges`) and `EdgeType::Eigrp`.
- **Verification:** `tests/questions/stable/eigrpEdges.ref` + `crates/hier_config_dataplane/tests/eigrp_and_rip.rs`.

### Phase 2 — Pure-Rust Minesweeper Symbolic Route-Policy Verification (`feat-minesweeper`)
- **`hier_config_dataplane/src/minesweeper.rs`:** Symbolic route-policy solver over `(prefix/len, local_preference, med, tag, origin, communities, as_path)` exploring `RoutePolicy` statement paths (`match_prefix_lists`, `match_acls`, `match_communities`, `match_as_path_*`, `match_not_*`, `continue_seq`, `call_policy`, `set_*`/`add_*`/`delete_*`) and double-checking synthesized witness routes against `evaluate_route_policy_full` for 100% soundness.
- **`hier_config_questions/src/minesweeper.rs`:** `SearchRoutePoliciesQuestion` (`searchRoutePolicies`), `CompareRoutePoliciesQuestion` (`compareRoutePolicies`), `ComparePeerGroupPoliciesQuestion`, plus `assert_route_policy_never_permits` and `assert_route_policies_equivalent`.
- **Verification:** `tests/questions/experimental/searchRoutePolicies.ref` + `crates/hier_config_dataplane/tests/minesweeper_route_policies.rs` + `crates/hier_config_questions/tests/minesweeper_questions.rs`.

### Phase 3 — Full Batfish Analysis, Reachability & Filter Questions (`questions-analysis`)
- **`hier_config_questions/src/analysis_questions.rs`:**
  - `DetectLoopsQuestion` (`detectLoops`)
  - `MultipathConsistencyQuestion`, `LoopbackMultipathConsistencyQuestion`, `SubnetMultipathConsistencyQuestion`
  - `CompareFiltersQuestion` (`compareFilters`) & `FindMatchingFilterLinesQuestion` (`findMatchingFilterLines`)
  - `BidirectionalReachabilityQuestion` (`bidirectionalReachability`)
  - `PrefixTracerQuestion` (`prefixTracer`)
  - `FilterTableQuestion` (`filterTable`)
- **Verification:** `tests/questions/experimental/{detectLoops,*MultipathConsistency,compareFilters,findMatchingFilterLines,bidirectionalReachability,prefixTracer,filterTable}.ref` + `crates/hier_config_questions/tests/analysis_questions.rs`.

### Phase 4 — Full Batfish Introspection, Diagnostics, Outliers & Specifiers (`questions-introspect`)
- **`hier_config_questions/src/specifiers.rs`:** Recursive-descent Batfish specifier grammar (regex, `@enter(...)`, `@vrf(...)`, `@role(...)`, union `,`, intersection `&`, difference `\`) powering all 6 `resolve*Specifier` questions.
- **`hier_config_questions/src/introspection_questions.rs`:**
  - Diagnostics & Unknowns Ledger: `fileParseStatus`, `initIssues`, `parseWarning`, `viConversionStatus`, `viConversionWarning`.
  - Structure & Property Tables: `definedStructures`, `referencedStructures`, `namedStructures`, `nodeProperties`, `interfaceMtu`, `switchedVlanProperties`, `evpnL3VniProperties`, `userProvidedLayer1Edges`, `bgpProcessConfiguration`, `bgpPeerConfiguration`, `bgpSessionStatus`, `ospfProcessConfiguration`, `ospfAreaConfiguration`, `ospfInterfaceConfiguration`, `ipsecSessionStatus`, `f5BigipVipConfiguration`, `a10VirtualServerConfiguration`, `aaaAuthenticationLogin`, `snmpCommunityClients`.
  - Consistency: `outliers` & `compareSameName`.
- **Verification:** All remaining `tests/questions/{stable,experimental}/*.ref` templates + `crates/hier_config_questions/tests/introspection_and_specifiers.rs`.

### Phase 5 — Full Batfish Question-Template Catalog & Grammar Corpus Harness (`batfish-grammar-suite`)
- **`crates/hier_config_batfish_compat/src/question_templates.rs`:** Validates all `28` stable + `46` experimental = **`74` upstream Batfish question templates** (`tests/questions/{stable,experimental}/commands`).
- **`crates/hier_config_batfish_compat/src/grammar_harness.rs`:** Exercises all `291` upstream configs in `tests/parsing-tests/` and all `23` error-recovery files in `tests/parsing-errors-tests/` (zero panics, deterministic lowering, same-vendor round-trip fidelity, residual metrics) plus offline grammar tests.
- **`crates/hier_config_batfish_compat/tests/batfish_grammar_and_questions.rs`:** Wires Tier-3 upstream grammar/control-plane testrigs alongside offline CI tests.

### Phase 6 — Thin PyO3 FFI Veneer, Stubs, Docs & Full-Workspace Verification (`py-parity-veneer`)
- Expose concise thin PyO3 methods on `NetworkSnapshot` for the new question families (`eigrp_edges`, `search_route_policies`, `compare_route_policies`, `detect_loops`, `multipath_consistency`, `compare_filters`, `find_matching_filter_lines`, `prefix_tracer`, `file_parse_status`, `node_properties`, `outliers`, `resolve_node_specifier`, etc.).
- Regenerate `hier_config/_hier_config_rust.pyi`, update `scripts/check_stub_types.py` & `tests/typing/`, add Python smoke tests, update `docs/user/network-analysis.md` & `CHANGELOG.md`.
- Run all final Rust, Python, Batfish corpus, dependency, and `mkdocs --strict` gates before merging and pushing.
