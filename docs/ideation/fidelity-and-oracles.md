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
3. **Metamorphic Testing:**
   - Verify semantics-preserving transformations automatically without requiring hand-written expected outputs:
     - Reordering non-overlapping ACL/firewall terms must yield **identical** symbolic reachability BDDs.
     - Renaming VRFs, ACLs, route-maps, or prefix-lists consistently across a config must produce isomorphic forwarding graphs.
     - Splitting a `/23` static route into two equivalent `/24` routes with identical next-hops must leave all-packets reachability unchanged.
     - Round-tripping `Vendor Config → NeutralDeviceConfig → Vendor Config` must produce identical dataplane reachability before and after rendering.
4. **Structure-Aware Parser Fuzzing:**
   - Run `cargo-fuzz` / LibFuzzer with grammar-aware mutators over Cisco IOS, NX-OS, IOS-XR, Arista EOS, Juniper Junos, FortiOS, and Linux inputs to guarantee panic-free parsing, bounded memory allocation, and deterministic lowering on malformed or adversarial inputs.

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

### Operational Benefits
- **Transparent Risk Communication:** Engineers and automated CI gates distinguish *mathematically proven* checks from *conditional* checks at a glance.
- **Data-Driven Codec Prioritization:** Aggregating the Unknowns Ledger across an entire fleet ranks unmodeled vendor directives by **(number of affected devices × number of critical flows traversing them)**, turning codec roadmap planning into an objective telemetry problem rather than guesswork.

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

### D. Anonymized Fleet Corpus Regression Gate
- Pass real enterprise snapshots through deterministic, topology-preserving anonymization (`netconan`-style IP/ASN/hostname/secret scrubbing) to build a permanent, shareable **regression corpus**.
- Run the anonymized corpus on every engine PR to catch parsing regressions, performance spikes, or behavioral drift before release.

---

## 4. Automated Vendor Behavior Learning (Top Priority)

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
- **Per-Vendor / Per-Feature Confidence Matrix:** Publish machine-readable confidence metadata (`oracle_verified`, `rfc_modeled`, `heuristic`, `unmodeled`) per `(Platform, Feature)` pair so the Unknowns Ledger can weight verdicts accurately.

---

## 5. High-Value Ingestion Adapters: Breadth vs. Depth

Rather than chasing dozens of low-usage legacy CLI dialects, prioritize adapters with the highest enterprise security and change-velocity impact:

- **Palo Alto Strata Cloud Manager (SCM) / Panorama via Terraform Plan JSON:**
  - *Why Terraform Plan JSON first:* Ingesting `terraform show -json` planned resource trees avoids SCM/Panorama REST API rate limits, requires zero live firewall credentials in CI, and evaluates **proposed pre-apply PR changes** natively.
  - *Modeled Semantics:* Security zones, address/service object groups, App-ID/service rules, pre/post rulebases, and source/destination NAT lower cleanly into `NeutralConfig`'s existing `security_zones`, `zone_policies`, `nat_rules`, and object-group structures.
- **Cloud & Kubernetes Policy Adapters:** Extend the same plan-JSON ingestion pattern to AWS VPC / Security Groups / Transit Gateway, Azure NSGs / vWAN, and Kubernetes `NetworkPolicy` / Gateway API manifests so on-prem and cloud changes verify in a single unified snapshot.
