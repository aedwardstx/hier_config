# Trust, Model Fidelity, Real-Device Oracles & Validation Hygiene

> *"Monitoring tells us what the network did. A verified digital twin tells us what it will do—and proves it before we touch production."*

Parity tests and high line coverage establish that an engine agrees with its own specification and reference tests, **not** that it faithfully models every quirk of real vendor network operating systems (NOS). Because fidelity caps the ceiling of every downstream capability—change gating, resilience analysis, compliance proofs, and agent autonomy—**closing the fidelity gap against real devices is the highest-leverage investment in the platform.**

---

## 1. Benchmark Hygiene & Independent Verification

Before treating performance or correctness numbers as production evidence, four testing hygiene gaps must be closed:

1. **Apples-to-Apples Harness Alignment:**
   - Standalone Rust and Python `PyO3` benchmark harnesses must execute the **exact same snapshot set, query set, and caching regime** (uncached single-pass vs. cached multi-query) so language-binding measurements cannot diverge from native core measurements.
   - Run head-to-head comparisons against Batfish on the **same hardware and OS** (native JVM vs. native Rust/PyO3) across both the common capability corpus and a **scaling curve** (`10` → `100` → `1,000` → `10,000` devices), measuring cold wall time, warm JIT wall time, OS kernel `maximum resident set size`, and physical `peak memory footprint`.
2. **Independent Test Authoring:**
   - Code and tests authored in the same AI-assisted session can share blind spots and tacit assumptions. Maintain a strictly separated **independent validation suite** written from vendor RFCs, operational incident postmortems, and live device outputs rather than from the engine's internal data structures.
3. **Metamorphic Testing *(initial suite shipped in `metamorphic_invariants.rs`)*:**
   - Verify semantics-preserving transformations automatically without requiring hand-written expected outputs:
     - Reordering non-overlapping ACL/firewall terms must yield **identical** symbolic reachability BDDs.
     - Renaming VRFs, ACLs, route-maps, or prefix-lists consistently across a config must produce isomorphic forwarding graphs.
     - Splitting a `/23` static route into two equivalent `/24` routes with identical next-hops must leave all-packets reachability unchanged.
     - Round-tripping `Vendor Config → NeutralDeviceConfig → Vendor Config` must produce identical dataplane reachability before and after rendering.
4. **Structure-Aware Parser Fuzzing *(deterministic suite shipped in `parser_fuzz_invariants.rs`)*:**
   - Run `cargo-fuzz` / LibFuzzer and deterministic grammar-aware mutators over Cisco IOS, NX-OS, IOS-XR, Arista EOS, Juniper Junos, FortiOS, VyOS, and Linux inputs to guarantee panic-free parsing, bounded memory allocation, and deterministic lowering on malformed or adversarial inputs.
5. **Internal Self-Consistency Cross-Checks *(core forward/bidirectional replay shipped in `behavioral_scenarios.rs` & `declarative_scenarios`)*:**
   - **Symbolic-vs.-Concrete Witness Replay:** Whenever the ROBDD engine (`SymbolicReachabilityEngine` / `reachability()`) emits a witness `Flow` for a `FlowDisposition`, automatically replay that concrete `Flow` through `TracerouteEngine` and assert the concrete disposition matches the symbolic disposition (mirroring how `minesweeper` double-checks against `evaluate_route_policy_full`). Extend this shipped gate to optional runtime production self-checks (`--self-check-witnesses`) and NAT64/multicast/filter-comparison witness pairs.
   - **Bidirectional Session Symmetry Cross-Check:** Assert that forward-plus-reverse symbolic reachability agrees with concrete `trace_bidirectional()` across stateful zone firewalls and NAT devices.
6. **Live Batfish A/B Differential CI Gate:**
   - Run `scripts/diff_batfish_oracle.py` against a pinned subset of upstream testrigs in CI and track exact symmetric diff counts (`layer3Edges`, `routes`, `filterLineReachability`) over time so behavioral regressions cannot slip in silently.

---

## 2. The Unknowns Ledger & Epistemic Verdicts

Every device in production contains commands that no neutral model covers yet (hardware QoS profiles, proprietary multicast knobs, exotic NAT ALGs, vendor-specific timers). Silently ignoring unmodeled lines creates **false confidence**.

Because `NeutralDeviceConfig` already preserves every unmodeled command in `ResidualConfig`, the query engine can attach a first-class **Unknowns Ledger** to every answer:

```text
Query Verdict Taxonomy
├── Proven         : Zero relevant unmodeled residual lineages on any device
│                    or interface in the query's Cone of Influence.
├── Conditional    : Answer holds under modeled semantics, accompanied by the
│                    exact list of (device, residual_lineage, category) items
│                    touching interfaces/VRFs/policies on the evaluated path.
└── Unverifiable   : A critical protocol or forwarding construct on the path
                     (e.g., an unmodeled dynamic routing process) prevents a
                     sound verdict.
```

### Operational Benefits & Next Integration Steps
- **Transparent Risk Communication:** Engineers and automated CI gates distinguish *mathematically proven* checks from *conditional* checks at a glance.
- **Data-Driven Codec Prioritization:** Aggregating the Unknowns Ledger across an entire fleet (`fleet_unknowns_summary()`) ranks unmodeled vendor directives by **(impact severity × affected devices × occurrences)**, turning codec roadmap planning into an objective telemetry problem rather than guesswork.
- **Default Verdict Propagation:** Automatically attach the path-scoped `EpistemicVerdict` (`proven` / `conditional` / `unverifiable`) to every `AuditFinding` in `NetworkAuditSuite` and every `reachability()` answer so callers never have to remember a separate ledger query to know whether a verdict is conditional.

---

## 3. Live-State Oracles & The Routing Time Machine

Static configuration analysis alone cannot see dynamic external BGP feeds, transient operational state, or undocumented vendor/carrier routing behavior. Combining configuration snapshots with live operational state closes this loop:

### A. BMP (RFC 7854 / RFC 9069) as Input and Continuous Oracle
- **BMP as Input (`Adj-RIB-In`):** Replace hand-maintained static external BGP announcements with live **post-policy `Adj-RIB-In`** feeds captured via BGP Monitoring Protocol (BMP), grounding the twin in the exact prefixes advertised by upstream carriers and peers.
- **BMP as Continuous Oracle (Hoyan-style):** Continuously diff the engine's modeled **`Loc-RIB`** against live BMP `Loc-RIB` (RFC 9069) streams. Every discrepancy falls into exactly one of three actionable buckets:
  1. **Model Bug:** The engine mis-modeled a vendor tie-breaker, route-map clause, or attribute rewrite.
  2. **Operational Drift:** A live router has out-of-band state or a failed session not reflected in the config repository.
  3. **Upstream/Provider Behavior:** An external peer is filtering, prepending, or rewriting communities differently from documented expectations.

### B. Routing Time Machine
- Persist periodic BMP RIB snapshots and deltas as immutable commits inside the `BLAKE3` Merkle snapshot store alongside device config commits.
- Engineers can check out **any historical timestamp** (`checkout("2026-08-14T03:12:00Z")`), replay exact reachability and traceroutes from an incident window, and bisect when a routing anomaly first appeared.

### C. State-Rich Configuration Backups
Augment scheduled configuration backups with lightweight operational state captures from each device:
- **LLDP / CDP neighbors** → ground-truth L1 physical topology (eliminating stale manual wiring tables).
- **ARP / ND + MAC tables** → exact L2/L3 host attachment and active endpoint location.
- **Live RIB / FIB dumps** → IGP (OSPF/IS-IS) and static-route oracle complementing BMP.
- **gNMI / OpenConfig Streaming State (Extension):** Ingest interface oper-status, BFD session state, and hardware TCAM utilization so the twin reflects real link/session liveness without polling CLI screens.

Every state-rich backup lands as an immutable commit on the `production` branch and automatically triggers the `NetworkAuditSuite` regression check.

### D. Anonymized Fleet Corpus & Incident Replay Bank
- **Anonymized Fleet Corpus (`netconan`-style):** Pass real enterprise snapshots through deterministic, topology-preserving anonymization (IP/ASN/hostname/secret scrubbing) to build a permanent, shareable **regression corpus** that exercises messy real-world formatting and interacting features (VRF + NAT + PBR + BGP + stateful firewalls simultaneously) on every PR.
- **Incident Replay Bank:** Convert every past network outage or near-miss (shadowed ACL, asymmetric stateful firewall drop, route leak, unintended STP root change) into a permanent regression fixture asserting the engine would have caught it pre-change.

---

## 4. Automated Vendor Behavior Learning (Top Priority)

*(Sequenced in Wave 4 immediately after Wave 1's privacy-safe structural residual clustering and Wave 2's cross-layer seam oracles so lab compute focuses strictly on the top 1% of high-impact vendor directives.)*

Instead of manually reverse-engineering vendor documentation—which is frequently incomplete or diverges across NOS releases—use real virtualized NOS images as an automated judge:

```text
1. Unknowns Ledger ranks top unmodeled directives by blast radius
        │
        ▼
2. Synthesize minimal differential probe topologies (A/B config pairs)
        │
        ▼
3. Execute probes in Containerlab (cEOS, FRR, SR Linux, vJunos, IOSv)
   & capture live RIB, FIB, ACL counters, and packet traces
        │
        ▼
4. Compare real-NOS oracle output against hier_config dataplane predictions
        │
        ▼
5. Codify verified semantics into hier_config_codecs + hier_config_dataplane
   and lock them in as permanent differential regression tests
```

### Extensions in the Same Spirit
- **Differential NOS Fuzzing:** Generate random valid policy combinations (e.g., interacting BGP communities, `continue` clauses, and aggregate suppression) and assert that `hier_config` agrees with Containerlab virtual routers across thousands of randomized cases.
- **Per-Vendor / Per-Feature Confidence Matrix:** Publish machine-readable confidence metadata (`real_nos_verified`, `batfish_oracle_verified`, `rfc_modeled`, `heuristic`, `unmodeled`) per `(Platform, Feature)` pair so the Unknowns Ledger reflects not only *missing* commands, but also *how thoroughly* the modeled commands have been validated.

---

## 5. Human-Verifiable Explainability ("Show Your Work")

Engineers adopt and trust a verification engine dramatically faster when they can independently verify its reasoning in ten seconds rather than treating a `PASS`/`FAIL` as a black box:

- **BGP Best-Path Reason Codes:** Record and display the exact tie-breaker that selected or rejected each candidate route (`local_pref`, `as_path_len`, `origin`, `med`, `ebgp_over_ibgp`, `igp_metric`, `router_id`).
- **Exact Drop & Rewrite Provenance:** Surface the exact ACL name and line number, NAT translation rule, or stateful-zone policy responsible for every drop or header rewrite.
- **Side-by-Side Differential Hop Traces:** In `differential_reachability()`, pair every newly permitted or newly blocked witness flow with a side-by-side before/after hop trace highlighting the exact device and policy line where behavior diverged.

---

## 6. High-Value Ingestion Adapters: Breadth vs. Depth

Rather than chasing dozens of low-usage legacy CLI dialects, prioritize adapters with the highest enterprise security and change-velocity impact:

- **Palo Alto Strata Cloud Manager (SCM) / Panorama via Terraform Plan JSON:**
  - *Why Terraform Plan JSON first:* Ingesting `terraform show -json` planned resource trees avoids SCM/Panorama REST API rate limits, requires zero live firewall credentials in CI, and evaluates **proposed pre-apply PR changes** natively.
  - *Modeled Semantics:* Security zones, address/service object groups, App-ID/service rules, pre/post rulebases, and source/destination NAT lower cleanly into `NeutralConfig`'s existing `security_zones`, `zone_policies`, `nat_rules`, and object-group structures.
- **Cloud & Kubernetes Policy Adapters:** Extend the same plan-JSON ingestion pattern to AWS VPC / Security Groups / Transit Gateway, Azure NSGs / vWAN, and Kubernetes `NetworkPolicy` / Gateway API manifests so on-prem and cloud changes verify in a single unified snapshot.

---

## 7. Integrated Cross-Layer Testing Strategy: Securing the Seams Behind Question Answers

High line coverage inside individual crates (`hier_config_codecs`, `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions`) does **not** by itself guarantee trustworthy answers to user-facing Questions. In a layered verification pipeline, the highest-severity defects almost always hide **at the seams between crates**, where Layer $L$ and Layer $L+1$ each pass their own unit tests while disagreeing on field population, scoping, or defaults:

| Seam Boundary | Classic Siloed-Test Blind Spot |
| :--- | :--- |
| **`Raw CLI / Cloud JSON` ↔ `hier_config_codecs`** | Dataplane unit tests construct `NeutralConfig` structs directly in Rust while vendor CLI lowering/emission for that field is missing, incomplete, or silently marks unmodeled lines `consumed`. |
| **`NeutralConfig + Facts` ↔ `hier_config_topology`** | Codec populates an interface attribute (`peer-unit`, `channel-group`, VLAN trunk list, VRF), but L2/L3/tunnel edge synthesis ignores or mis-scopes it. |
| **`Topology + IR` ↔ `Control Plane`** | Codec parses a routing knob (`GRACEFUL_SHUTDOWN`, `default-metric`, `rib-scale`, `deterministic-med`) into IR, but `Dataplane::from_snapshot` omits wiring it into convergence. |
| **`Concrete Walk` ↔ `Symbolic ROBDD / DEC×AP`** | Concrete `TracerouteEngine` and symbolic `SymbolicReachabilityEngine` diverge on custom `service_object_groups`, inline virtual-wire zones, NAT66, or host-bound `lo0` filters. |
| **`Dataplane` ↔ `hier_config_questions` ↔ `PyO3`** | Engine implements a capability (`trace_bidirectional`, `PathConstraints`, `ignore_filters`, `ActiveOnly` auto-hydration), while the Question wrapper or Python FFI drops a flag or calls a stale helper. |

To maximize confidence in **the actual answers returned by Questions**, the testing strategy shifts from horizontal per-crate silos to **six integrated cross-layer guarantees**:

```mermaid
flowchart TD
    IN["Raw Vendor CLI + Cloud JSON + L1/LLDP/ARP/BMP Facts\n(Declarative Scenario JSON + Single-Flip MC/DC Perturbations)"]
    S1["Tree & Codec Layer\n(hier_config_core -> hier_config_codecs -> NeutralConfig + ResidualConfig)"]
    S2["Topology & Cloud Layer\n(hier_config_topology + hier_config_cloud)"]
    S3["Control-Plane Convergence\n(OSPF / IS-IS / EIGRP / RIP / BGP / EVPN)"]
    S4A["Concrete Engine\n(Traceroute / TestFilters / PolicyEval)"]
    S4B["Symbolic Engines\n(ROBDD / Factored DECxAP / Minesweeper)"]
    S5["Question & Epistemic Layer\n(AnswerTable + Reason Provenance + EpistemicVerdict + PyO3)"]

    IN --> S1 --> S2 --> S3
    S3 --> S4A & S4B --> S5

    O1["1. Semantic Round-Trip Oracle:\nAnswer(Q, Raw) == Answer(Q, Emit(Lower(Raw)))"] -.-> S1 & S5
    O2["2. Cross-Engine Equivalence:\nConcrete Witnesses == Symbolic BDD == DECxAP"] -.-> S4A & S4B
    O3["3. Mode & Incremental Invariance:\nFull == ActiveOnly == LazyFIB == Fork == PyO3"] -.-> S2 & S3 & S5
    O4["4. Relational Question Laws &\nSeam-Mutation Gates + Containerlab NOS"] -.-> S5
```

### 7.1 Mandatory Vertical-Slice Acceptance Rule ("Raw-Artifact-In, Question-Answer-Out")

No protocol knob, firewall/NAT behavior, or Question capability is considered complete on IR-struct unit tests alone. Every feature requires at least one **pure declarative vertical scenario** (`testdata/scenarios/`) that:

1. Ingests **raw vendor CLI text / OpenConfig / cloud JSON** (plus `layer1_edges` or `operational_facts` where relevant).
2. Evaluates a user-facing **Question** (`routes`, `bgp_rib`, `reachability`, `bidirectional_traceroute`, `search_route_policies`, `filter_line_reachability`, etc.).
3. Includes at least one **single-condition MC/DC perturbation** (`replace_cli` or link flip) proving that toggling that exact CLI line flips the Question's `AnswerTable` output as expected.

### 7.2 Four-Way Cross-Engine Invariance Oracles on Every Question

Instead of trusting a single code path, every vertical scenario automatically cross-checks independent evaluators against one another:

1. **Semantic Round-Trip Invariance (`Answer(Q, Raw) == Answer(Q, Emit(Lower(Raw)))`):**
   Re-emit vendor CLI from `NeutralDeviceConfig`, re-parse it into a fresh `NetworkSnapshot`, re-execute every Question in the scenario, and assert **row-for-row `AnswerTable` equality**. Any silent `consumed.mark` drop or asymmetric codec bug that alters network behavior fails immediately.
2. **Bidirectional Concrete ↔ Symbolic Witness & Counterexample Replay:**
   Extend witness replay beyond forward `ReachabilityQuestion` to **every symbolic/concrete pair**:
   - `ReachabilityQuestion` (ROBDD & Factored `DEC×AP`) ↔ `TracerouteQuestion`
   - `BidirectionalReachabilityQuestion` ↔ `BidirectionalTracerouteQuestion`
   - `SearchFiltersQuestion` / `CompareFiltersQuestion` ↔ `TestFiltersQuestion`
   - `SearchRoutePoliciesQuestion` / `CompareRoutePoliciesQuestion` (Minesweeper) ↔ `TestRoutePoliciesQuestion`
3. **Execution-Mode & Incremental Invariance (`Full == ActiveOnly == LazyFIB == Parallel == Fork`):**
   Every Question must produce identical rows and identical `EpistemicVerdict` across eager `LoweringMode::Full`, demand-driven `LoweringMode::ActiveOnly` (verifying that Questions referencing dormant ACLs/policies trigger transparent auto-hydration instead of returning empty tables), `from_snapshot_lazy`, and incremental `fork_with_snapshot()`.
4. **Cross-Language Boundary Parity (`Rust AnswerTable == Python PyO3 == Service JSON/Arrow`):**
   Execute a shared vertical scenario slice through Python `hier_config.experimental.NetworkSnapshot` (and future Arrow Flight / REST endpoints) to verify that parameter defaults, specifier resolution, column types, and `EpistemicVerdict` metadata never drift across FFI or RPC boundaries.

### 7.3 Relational & Algebraic Question Laws (Property-Based Cross-Question Checks)

Even without external ground truth, different Questions obey strict mathematical identities over *any* generated or real topology (`proptest` + fleet corpus):

- **Projection Consistency:** `DestinationReachability(P)` must equal the destination projection of `Reachability(dst = P)` for all prefixes $P$.
- **Dead-Line Elimination Equivalence:** Removing every line flagged unreachable by `FilterLineReachabilityQuestion` from an ACL or zone policy must yield `CompareFiltersQuestion == ∅` and leave `ReachabilityQuestion` invariant.
- **Policy Tightening Monotonicity:** Changing a pure ACL `permit` line to `deny` (with no PBR/NAT coupling) must satisfy $\text{AcceptedFlows}_{\text{after}} \subseteq \text{AcceptedFlows}_{\text{before}}$ (`DifferentialReachabilityQuestion` `increased_reachability == ∅`).
- **Dormant-Structure Independence:** Appending an unreferenced ACL, object-group, prefix-list, or route-map must increment `UnusedStructuresQuestion` by `1` while leaving `RoutesQuestion`, `BgpRibQuestion`, and `ReachabilityQuestion` **100% unchanged**.
- **Epistemic Soundness:** Injecting an unmodeled routing or firewall residual command onto an active transit interface on path $\pi$ must **never** return `EpistemicVerdict::Proven` for queries traversing $\pi$.

### 7.4 Seam-Mutation Testing ("Proving Tests Observe the Wires")

Line coverage only proves a line executed—not that any downstream Question actually depended on its effect. Scheduled **seam-mutation runs** (`cargo-mutants` scoped to boundary adapters: `codec -> IR` field assignments, `IR -> ControlPlane` builders, `Dataplane -> Question` option builders, and `UnknownsLedger` classifiers) verify that mutating any cross-layer wire causes at least one vertical Question assertion to fail. Surviving mutants pinpoint "dead wires" directly.

### 7.5 Reason-Code & Provenance Assertions ("Right Answer for the Right Reason")

Coincidental correctness—such as a flow being `Denied` by a missing route or wrong zone default rather than by ACL line 20—hides cancelling bugs across layers. Vertical scenarios should assert **structured answer provenance** alongside verdicts:

- **Routing Questions:** Assert `winning_reason` (e.g., `BgpTieBreak::LocalPreference`, `OspfIntraOverInter`, `AdminDistance`) and `originating_protocol` rather than next-hop IP alone.
- **Security & Traceroute Questions:** Assert the exact `(node, filter_name, line_sequence_or_rule_name, pre_nat_flow -> post_nat_flow)` hop trace and `EpistemicVerdict` alongside `FlowDisposition`.

### 7.6 Unified External-Oracle Harness over Declarative Scenarios

Because `testdata/scenarios/` is now a clean, engine-agnostic JSON format (`configs + layer1_edges + facts + checks`), the **exact same scenario files** can drive three runners:
1. `hier_config` (`declarative_scenarios` — `< 5s` on every PR),
2. **Batfish Differential Runner** (`scripts/diff_batfish_oracle.py` — nightly A/B schema & answer comparison), and
3. **Containerlab Real-NOS Runner** (booting `cEOS`, `FRR`, `SR Linux`, `vJunos` on the scenario's configs + `layer1_edges`, collecting live RIB/BGP/ping/traceroute/counter state, and grading `hier_config`'s Question answers directly against real NOS behavior).
