# Semantic Compliance Workflows with `NeutralConfig`

> **Status:** Experimental Roadmap & Design Proposal  
> **Scope:** Downstream workspace crates (`hier_config_ir`, `hier_config_codecs`, `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions`, `hier_config_server`). Leaves `hier_config_core` untouched.

Traditional configuration compliance tools treat compliance as a **text diff problem**: compare `running` CLI text to `intended` CLI text, emit a `remediation` CLI patch, and hope an engineer catches anything dangerous during change review.

`hier_config` v4 uniquely combines two engines in one workspace:

1. **Deterministic syntax-transition operators** (`hier_config_core`): `remediation()`, `future()`, `rollback`, and tag filtering.
2. **Typed vendor-neutral semantic modeling** (`hier_config_ir` + `hier_config_codecs` + `hier_config_dataplane`): `NeutralDeviceConfig = NeutralConfig + ResidualConfig`, `StructureGraph`, `semantic_diff()`, and symbolic ROBDD reachability.

This document explores how to compose those two engines so `NeutralConfig` models not only static snapshots, but the **entire compliance state trajectory**—including **intermediate configurations**, **future-state convergence**, and **rollback fidelity**.

---

## 1. Why Parsing the Remediation Config Directly Does Not Work

A natural first instinct is to pass `remediation_config` directly into a vendor codec (`codec.parse(remediation)`). That approach breaks down for fundamental reasons:

- **Remediation is a non-monotonic imperative patch, not a state.** Commands such as `no neighbor 10.0.0.2`, `no ip access-group EDGE_IN in`, or `delete protocols bgp group EBGP` express *transitions* that cannot be represented as a standalone `NeutralConfig` without knowing what existed beforehand.
- **Partial stanzas lack required context.** A remediation block like:
  ```text
  router bgp 65000
    neighbor 10.0.0.2 route-map NEW_IN in
  ```
  omits `remote-as`, `update-source`, and peer-group inheritance. Parsed in isolation, it looks incomplete or invalid.
- **Order-dependent driver semantics.** `sectional_overwrite`, `idempotent_for`, `negate_with`, and `per_line_sub` only have well-defined meaning when applied to a concrete baseline tree.

**Key takeaway:** Never parse a remediation patch in isolation. Instead, **apply the patch through `hier_config_core::future()` to produce complete, valid configuration states**, and parse *those* states into `NeutralDeviceConfig`.

---

## 2. The Compliance State Diamond

In any compliance workflow, `hier_config_core` already gives us four (or five) complete, parseable configurations:

```text
                        remediation = running.remediation(intended)
        +-----------+ ---------------------------------------------> +-----------+
        |  running  |                                                |  future   |
        |   (S_0)   | <--- rollback = future.remediation(running) -- |   (S_k)   |
        +-----------+                                                +-----------+
              |                                                            |
              |  semantic_diff(running, post_rollback)                     |  semantic_diff(future, intended)
              v                                                            v
     +------------------+                                           +------------+
     |  post_rollback   |                                           |  intended  |
     | future(rollback) |                                           |  (target)  |
     +------------------+                                           +------------+
```

Parsing each vertex into `NeutralDeviceConfig` unlocks **three distinct semantic diffs**, each answering a different operational question:

| Semantic Comparison | Operational Question Answered |
|---------------------|-------------------------------|
| `semantic_diff(running, future)` | **Actual Change Impact:** What will applying `remediation` *actually* change in routing, interfaces, ACLs, VRFs, and management? |
| `semantic_diff(future, intended)` | **Convergence Gap:** After applying `remediation`, does the device actually match `intended`—or did tag filters, `sectional_overwrite` exclusions, or missing driver rules leave residual drift? |
| `semantic_diff(running, post_rollback)` | **Rollback Fidelity Proof:** If we abort and apply `rollback`, does the device return to the *exact* pre-change semantic state—or did a destructive negation / implicit default cause irreversible drift? |

Notice why **`running -> future`** is strictly superior to **`running -> intended`** for describing a remediation:

- When a workflow uses **tag filtering** (`include_tags` / `exclude_tags`), **partial templates**, or **custom driver rules**, `future` diverges intentionally from `intended`.
- Comparing `running` to `future` communicates the **exact semantic effect of the remediation patch that is about to be pushed**, never over-reporting changes that were filtered out or under-reporting side effects of a `sectional_overwrite`.

---

## 3. Modeling Intermediate Configurations (The State Trajectory `S_0 -> S_1 -> ... -> S_k`)

Real network devices without atomic commit-confirmed semantics (Cisco IOS/IOS-XE, NX-OS, Arista EOS outside configure-session, HP ProCurve/Comware, etc.) apply remediation commands **sequentially**. Even when `S_0` (`running`) and `S_k` (`future`) are both 100% compliant, an **intermediate state `S_i`** can cause an outage or security exposure.

### 3.1 Stepwise `future()` Trajectory

Partition `remediation` into ordered execution units `r_1, r_2, ..., r_k` (by top-level section, by dependency barrier, or by line for critical stanzas) and fold through `hier_config_core::future()`:

```text
S_0 = running
S_1 = S_0.future(r_1)   -->  NeutralDeviceConfig(S_1)
S_2 = S_1.future(r_2)   -->  NeutralDeviceConfig(S_2)
...
S_k = S_{k-1}.future(r_k) == future  -->  NeutralDeviceConfig(S_k)
```

Because each `S_i` is a **complete, syntactically valid device config**, every existing `hier_config` v4 verifier works on `S_i` with zero special cases:

- **`StructureGraph::from_neutral(S_i)`** — catches **transient undefined references** (e.g., applying `ip access-group NEW_ACL in` on an interface in `r_1` before `ip access-list extended NEW_ACL` is created in `r_2`).
- **Transient Security / Lockout Detection** — catches **ACL / VTY / BGP policy windows** where `r_1` deletes an old filter (`no ip access-list extended EDGE_IN`) and `r_2` recreates it, leaving `S_1` either wide-open (`permit any` on platforms with missing-ACL pass-through) or locked out (cutting off the automation session mid-push!).
- **Transient Dataplane Invariants** — evaluates critical `NetworkAuditSuite` / Policy-as-JSON assertions (e.g., management reachability, PCI isolation, loop freedom) on `S_i` to prove **zero-downtime, zero-exposure transitions**.
- **Per-Stanza Semantic Provenance** — computing `semantic_diff(S_{i-1}, S_i)` tags each remediation CLI stanza `r_i` with the exact `NeutralConfig` domain and object it mutates (e.g., `r_3 -> routing.bgp_processes[65000].neighbors[10.0.0.2]`).

### 3.2 Automated Safe Reordering & Bridge Synthesis

When an intermediate state `S_i` fails a transient invariant while `S_k` passes, `NeutralConfig` + `StructureGraph` can guide safe remediation synthesis:

1. **Dependency-aware topological reordering:** Move object-creation stanzas (`prefix-list`, `route-map`, `acl`, `vrf`) ahead of interface/BGP attachment stanzas, and move old-object deletion stanzas *after* detachment.
2. **Make-before-break bridge steps:** When modifying an in-use ACL or route-map in place would create a transient hole in `S_i`, synthesize a temporary versioned object (`EDGE_IN_V2`), swap the reference atomically, then remove `EDGE_IN`.
3. **Multi-device rollout waves:** Extend `S_0 -> ... -> S_k` across a fleet (e.g., Spine-1 before Spine-2, Active MLAG peer before Standby) to verify **N-1 redundancy** holds at every intermediate fleet wave.

---

## 4. High-Value Compliance Workflows Unlocked by `NeutralConfig`

### 4.1 Semantic Change Risk Classification & Auto-Approval

Instead of forcing CAB reviewers to read hundreds of lines of raw CLI diff, classify `semantic_diff(running, future)` into structured risk tiers:

| Risk Tier | Semantic Condition | Example | Policy Action |
|-----------|-------------------|---------|---------------|
| **Tier 0 — Syntactic No-Op** | `semantic_diff(running, future) == ∅` and `residual_diff == ∅` | Whitespace, key ordering, equivalent CIDR/mask syntax, redundant defaults | Auto-approve or suppress noisy remediation |
| **Tier 1 — Management / Cosmetic** | Diff confined to `system` (descriptions/banners) and `management` (NTP, syslog, SNMP) | Adding NTP server `192.0.2.123` | Standard automated rollout |
| **Tier 2 — Policy / Security** | Diff touches `policy`, `security` (ACLs, NAT, zone policies) | Tightening VTY ACL or updating BGP route-map | Require BDD `differential_reachability()` + isolation assertions |
| **Tier 3 — Control-Plane / Forwarding** | Diff touches `interfaces` (IP/MTU/admin), `vrfs`, `routing`, `switching` (STP/MLAG/VLAN), `overlays` | Changing BGP ASN, MTU, or VXLAN VNI | Require full fleet CoI dataplane + rollback fidelity proof |
| **Tier 4 — Unmodeled Residual Change** | `residual_diff` contains non-cosmetic unmodeled lines | Vendor feature not yet in `NeutralConfig` | Mark `Conditional` / `Unverifiable` and require human review |

### 4.2 Tag-Filter Blast-Radius Verification

`hier_config` remediation workflows frequently use **tags** (`include_tags={"ntp"}`, `exclude_tags={"bgp"}`) to run targeted compliance sweeps. Misconfigured tag rules can silently pull in unrelated commands.

With `NeutralConfig`:

1. Compute `future_tagged = running.future(remediation.filtered_by_tags(tags))`.
2. Compute `delta = semantic_diff(running, future_tagged)`.
3. Assert a **domain confinement contract**: e.g., *"A remediation tagged `ntp` may ONLY mutate `management.time_and_naming.ntp_servers` and MUST produce zero changes in `routing`, `interfaces`, `security`, or `switching`."*

If a tag rule accidentally matches an interface or BGP line, the confinement check fails immediately in CI before touching a device.

### 4.3 Multi-Vendor Semantic `RemediationReporter`

Today, `RemediationReporter` aggregates remediation compliance by raw CLI line text. Across a heterogeneous fleet (Arista EOS + Cisco NX-OS + IOS-XR + Juniper Junos + Aruba AOS-CX), the same policy drift renders as completely different CLI commands.

Aggregating `semantic_diff(running, future)` in `NeutralConfig` space enables **vendor-agnostic fleet compliance reporting**:

- *"142 devices (68 EOS, 44 NX-OS, 30 AOS-CX) are non-compliant on primary NTP `192.0.2.123`."*
- *"19 devices across 3 vendors have BGP `maximum-prefix` drift."*
- *"4 devices have remediation patches that would violate `iso_pcid_vrf_cannot_fwd_isp` if applied."*

### 4.4 Epistemic Honesty via `ResidualConfig` Diffing

Because `NeutralDeviceConfig` preserves unmodeled lines in `ResidualConfig`, we never have to pretend coverage is 100%:

- Compute `residual_diff = diff(running.residual, future.residual)`.
- If `residual_diff` is empty (or cosmetic-only), the compliance report carries a **`Proven`** epistemic badge: 100% of the remediation's behavioral impact was analyzed semantically and in the dataplane.
- If `residual_diff` is non-empty, surface the exact unmodeled remediation lines alongside the semantic diff with a **`Conditional` / `Unverifiable`** warning—and feed those lines directly into the codec-gap audit loop.

### 4.5 Closed-Loop Pre-Change Fleet Simulation (Studio UI, REST & MCP)

In `hier_config_server` and `hier_config_ui`, a compliance workflow can become a first-class interactive **"Remediation Preview"** mode:

1. Submit `(device, intended_config)` or `(device, remediation_config)` against an active snapshot (even a 4,661-device lazy repo via Cone-of-Influence hydration).
2. The server computes `remediation`, `future`, `rollback`, `post_rollback`, and optional intermediate states `S_1..S_k`.
3. The UI displays side-by-side:
   - **Minimal CLI Remediation & Rollback** (from `hier_config_core`),
   - **Structured Semantic Diff** (`NeutralConfig` domains + per-stanza provenance + `ResidualConfig` epistemic badge),
   - **Transient Hazard Timeline** (`S_0 -> S_1 -> ... -> S_k` with any intermediate undefined references or lockouts highlighted),
   - **Differential Dataplane & Policy-as-JSON Assertion Results** (which of the attached assertions flip `FAIL -> PASS`, stay `PASS`, or regress `PASS -> FAIL`!).

---

## 5. Proposed API Sketch (Zero Changes to `hier_config_core`)

All of these capabilities compose cleanly in a new `compliance` module inside `hier_config_questions` (or `hier_config_codecs` + `hier_config_server`):

```rust
pub struct SemanticCompliancePlan {
    /// Minimal CLI remediation and rollback from `hier_config_core`.
    pub remediation_lines: Vec<String>,
    pub rollback_lines: Vec<String>,

    /// Complete modeled states at each vertex of the compliance diamond.
    pub running: NeutralDeviceConfig,
    pub future: NeutralDeviceConfig,
    pub intended: Option<NeutralDeviceConfig>,
    pub post_rollback: NeutralDeviceConfig,

    /// Semantic deltas across the diamond.
    pub change_delta: SemanticDiff,           // running -> future
    pub convergence_gap: Option<SemanticDiff>,// future -> intended
    pub rollback_drift: SemanticDiff,         // running -> post_rollback

    /// Unmodeled residual lines touched by the remediation (epistemic trust).
    pub residual_delta: ResidualDiff,
    pub risk_tier: ComplianceRiskTier,

    /// Optional stepwise intermediate trajectory S_0 -> S_1 -> ... -> S_k.
    pub intermediate_steps: Vec<IntermediateStepReport>,
}

pub struct IntermediateStepReport {
    pub step_index: usize,
    pub cli_stanza: Vec<String>,
    pub mutated_domains: Vec<String>,
    pub undefined_references: Vec<UndefinedReference>,
    pub violated_invariants: Vec<String>,
}
```

---

## 6. Phased Implementation Path

| Phase | Deliverable | Value Unlocked |
|-------|-------------|----------------|
| **Phase 1 — Compliance Diamond** | `SemanticCompliancePlan::analyze(running, intended, driver)` computing `change_delta`, `convergence_gap`, `rollback_drift`, `residual_delta`, and `risk_tier` | Accurate semantic summary of what remediation will do, convergence verification, rollback fidelity proof, and syntactic no-op suppression |
| **Phase 2 — Tag Confinement & Fleet Reporter** | Domain-confinement assertions for tagged remediations + vendor-agnostic `SemanticRemediationReporter` | Safe automated tag-scoped sweeps and unified multi-vendor compliance dashboards |
| **Phase 3 — Intermediate Trajectory (`S_0..S_k`)** | Stanza-by-stanza `future()` stepping with `StructureGraph` + lockout/ACL-window checks and per-stanza provenance | Catches transient undefined references, management lockouts, and temporary security holes before push |
| **Phase 4 — Fleet Differential Gate & Studio UI** | CoI snapshot overlay evaluating attached Policy-as-JSON suites on `future` and `S_i`, exposed in REST, MCP, and Studio UI | Closed-loop "prove compliance + zero regression + safe rollback" before a single CLI command runs |
| **Phase 5 — Safe Reordering & Bridge Synthesis** | Topological stanza reordering + make-before-break bridge synthesis when `S_i` violates an invariant | Automatically turns unsafe naive remediations into zero-downtime, zero-exposure transition plans |
