# Scenario-Driven >99% Coverage + Optional Local MC/DC Testing Plan

## 1. Goal & Non-Negotiable Principles

Achieve **`>99%` line coverage** on `stable` Rust/Python CI while incorporating **Modified Condition/Decision Coverage (MC/DC)** via **scenario-based tests** (`configs + topology -> behavioral assertions`) and an **optional local nightly branch/MC/DC diagnostic** (`./scripts/build.py mcdc` — **not** required in CI).

!!! important "Hard Testing Principles"
    1. **Strictly Additive — Zero Existing Tests Removed:** All existing unit, integration, `batfish_compat`, `scale_regression`, `reversibility_invariants`, and `metamorphic_invariants` tests remain untouched. New declarative scenarios expand coverage on top of them.
    2. **Network-Engineering Realism:** Every scenario must represent a coherent, realistic network design (valid RFC 1918/6598/5737/2001:db8:: addressing, matching link subnets `/30`/`/31`/`/127`, realistic private ASNs `64512–65534`, plausible roles such as spine-leaf, WAN edge, campus core, or DMZ firewall, and authentic vendor CLI idioms)—never contrived topologies that would not exist in production.
    3. **Mandatory `NeutralConfig`-Only Identical Emission:** Every config parsed in a scenario (base *and* perturbations) must round-trip **identically through `NeutralConfig` alone** (`input CLI -> NeutralConfig -> emitted CLI == input CLI`, with empty `residual_config` for all modeled stanzas and zero `WorkflowRemediation` diff). Only explicit negative/malformed-input scenarios (Matrix #12) or standalone non-`Tree` codecs may opt out.

---

## 2. Architecture Overview

```mermaid
flowchart LR
    S["Declarative Scenario JSON\n(Realistic Base + N Single-Flip Perturbations)"] --> R["Modular Scenario Runner v2\n(tests/declarative_scenarios/*.rs)"]
    R --> E["Strict NeutralConfig-Only\nIdentical Emission Check"]
    R --> B["Base Snapshot\n(All Conditions Hold)"]
    R --> P["N Single-Flip Forks\n(1 Config/Link/Flow Delta Each)"]
    E & B & P --> M["5x Multiplier Harness\n(Emit==Input, BDD==Trace, Lazy==Eager, Fork==Cold)"]
    M --> C1["Required Stable CI Gate:\ncargo llvm-cov >= 99% Lines + pytest >= 99%"]
    M --> C2["Optional Local Non-CI Check:\n./scripts/build.py mcdc (nightly llvm-cov)"]
```

### Why Scenario Perturbations Deliver MC/DC on Stable CI
For an OSPF adjacency gate `mtu_ok && mask_ok && net_type_ok && timers_ok && !passive`:
- **Line/branch coverage** passes with 2 scenarios (`T,T,T,T,T -> Up` and `F,F,T,T,F -> Down`), masking broken conditions.
- **MC/DC** requires **1 baseline + $N$ single-condition flips**, proving each atomic condition independently flips the outcome while all other conditions stay fixed.
- Encoding those $N$ flips as `perturbations` in each scenario JSON enforces **behavioral MC/DC on `stable` CI** on every PR, while `./scripts/build.py mcdc` (`cargo +nightly llvm-cov --branch`) remains an **optional local diagnostic** to spot any missed compound conditions in `src/`.

### Automatic 5x Invariant Multiplier (Per Base & Perturbation)
Every scenario executed by `crates/hier_config_questions/tests/declarative_scenarios/` automatically verifies:
1. **Strict `NeutralConfig`-Only Identical Emission:** Lower raw CLI → strip/assert empty `residual_config` → render from `NeutralConfig` alone → assert emitted CLI is **identical** to the input CLI (and yields zero `WorkflowRemediation` diff).
2. **Explicit Domain Assertions:** All `checks` (`routes`, `bgp_rib`, `reachability`, non-reachability, `traceroute`, session status, loops, ACL shadowing, audit suites, etc.).
3. **Concrete ↔ Symbolic Witness Replay:** Sample concrete flows from every symbolic `reachability` / `search_filters` BDD and replay through `TracerouteEngine` / `TestFiltersQuestion` to prove identical verdicts.
4. **Fast-Path ↔ Reference-Path Equivalence:** Run both eager (`Full`) and fleet-scale (`ActiveOnly` + `from_snapshot_lazy` + test-mode parallel/stub threshold = `2`) paths and assert identical answers.
5. **Incremental Fork ↔ Cold Equivalence:** Perturbations executed via `Dataplane::fork_with_snapshot()` must match cold `Dataplane::from_snapshot` results (plus automatic `DifferentialRoutesQuestion` / `DifferentialReachabilityQuestion` execution).

---

## 3. Coverage & Optional MC/DC Targets by Tier

| Tier | Crate / Module | Required Stable CI Gate | Optional Local Nightly MC/DC Goal | Key Compound Decisions |
| :--- | :--- | :--- | :--- | :--- |
| **Tier A (Core Decisions)** | `hier_config_dataplane` (`control_plane`, `ospf_advanced`, `eigrp_rip`, `firewall`, `acl`, `nat_pbr`, `traceroute`, `symbolic`) | **>= 99% line** | **>= 98% condition / MC/DC** | BGP 13-step best-path & multipath; RFC 1997 `NO_EXPORT`/`NO_ADVERTISE`/`LOCAL_AS`; iBGP/RR/confed split-horizon; per-VRF local-IP `NEXT_HOP`; OSPF area/NSSA/priority-0 DR; `ZonePolicyRule` `(match ^ negate)`; NAT/PBR; Junos `lo0` protect-RE. |
| **Tier A (Core Decisions)** | `hier_config_questions` (`routing_sessions`, `unknowns`, `assertions`, `minesweeper`) & `hier_config_topology` (`layer2`, `layer3`, `stp`, `advanced`) | **>= 99% line** | **>= 98% condition / MC/DC** | BGP/OSPF session compatibility (ASN, VRF, MD5, timers, MTU, mask, net-type, passive); L2 trunk/native-VLAN & STP tie-breakers; VXLAN RT/VNI & IPsec proposal matching; `EpistemicVerdict` downgrades. |
| **Tier B (Codecs & Cloud)** | `hier_config_codecs`, `hier_config_cloud`, `hier_config_ir`, `hier_config_core` | **>= 99% line** | **>= 95% branch** | Vendor CLI parsing + identical `NeutralConfig`-only emission; AWS/Azure/GCP route/SG/NACL lowering. |
| **Tier C (Internals)** | `hier_config_simd`, `BddArena`, `RouteArena` | **>= 99% line** | Property parity | Scalar-vs-SIMD lane boundaries (`0..=65`); BDD GC/rehash; `RouteArena` overflow slots. |

---

## 4. Declarative Scenario Schema (Base + Single-Flip Perturbations)

`crates/hier_config_questions/tests/declarative_scenarios/` supports `perturbations`, `layer1_edges`, `cloud`, `external_bgp_announcements`, `operational_facts`, `generated_static_routes`, `cli_outputs`, `connectivity_probes`, 27 vendor/schema platforms (including `OPENCONFIG`), 70+ native question types, and strict emission verification (`require_identical_neutral_emit`):

```json
{
  "schema_version": 1,
  "name": "ospf_wan_edge_mcdc_matrix",
  "description": "Two IOS-XE WAN edge routers over a /30 transit link verifying OSPF adjacency MC/DC independence pairs.",
  "require_identical_neutral_emit": true,
  "devices": [
    { "name": "edge-r1", "platform": "CISCO_IOS", "config": "..." },
    { "name": "edge-r2", "platform": "CISCO_IOS", "config": "..." }
  ],
  "layer1_edges": [
    { "node1": "edge-r1", "iface1": "GigabitEthernet0/0", "node2": "edge-r2", "iface2": "GigabitEthernet0/0" }
  ],
  "checks": [
    { "question": "ospf_session_compatibility", "expect": { "rows": [{ "status": "UNIQUE_MATCH" }] } },
    { "question": "routes", "params": { "nodes": ["edge-r1"], "protocols": ["ospf"] }, "expect": { "min_rows": 1 } }
  ],
  "perturbations": [
    {
      "id": "flip_mtu_mismatch",
      "condition": "mtu_equal",
      "replace_cli": { "device": "edge-r2", "target": "  mtu 1500", "replacement": "  mtu 1400" },
      "checks": [{ "question": "ospf_session_compatibility", "expect": { "rows": [{ "status": "INCOMPATIBLE", "reason": "OSPF IP MTU mismatch" }] } }]
    },
    {
      "id": "flip_hello_timer",
      "condition": "timers_equal",
      "replace_cli": { "device": "edge-r2", "target": "  ip ospf hello-interval 10", "replacement": "  ip ospf hello-interval 20" },
      "checks": [{ "question": "ospf_session_compatibility", "expect": { "rows": [{ "status": "INCOMPATIBLE", "reason": "OSPF hello interval mismatch" }] } }]
    }
  ]
}
```

### Network Engineering Authoring Checklist (Applied to Every Scenario)
- **Addressing & Links:** Realistic interface naming (`GigabitEthernet0/0`, `Ethernet1`, `xe-0/0/0`, `port1`), non-overlapping loopbacks (`/32` / `/128`), properly matched transit subnets (`/30`, `/31`, `/127`), and explicit `layer1_edges` whenever L2/STP/LAG/VLAN semantics are under test.
- **Control Plane:** Authentic routing design (IGP underlay + loopback iBGP/RR or direct eBGP peering, valid router-IDs, realistic communities/MED/LP/AD values, realistic VRF Route Distinguishers and Route Targets).
- **Security & Reachability:** Assert both **positive reachability** (intended application flows permitted & NAT-translated accurately) and **negative reachability** (cross-VRF isolation, blocked management ports, asymmetric/blackholed drops).
- **Canonical Input Syntax:** Author scenario configs in canonical vendor syntax so `input CLI -> NeutralConfig -> emitted CLI` matches **identically** without residual crutches.

---

## 5. Decision Hygiene Rules (Keeping `>99%` & MC/DC Clean)

!!! tip "Enforced Automatically in CI"
    LLVM's MC/DC bitmap tracker caps compound expressions at **6 conditions** per decision. `scripts/check_decision_hygiene.py` (wired into `./scripts/build.py lint` and `lint-and-test`) automatically enforces Rules #1 and #3 across all Tier A crates so oversized predicates and coupled conditions cannot regress.

1. **Cap Compound Predicates at `<= 5` Atomic Conditions:** Decompose large boolean guards into named domain helpers (`is_ebgp_export_permitted(...)`, `has_matching_ospf_timers(...)`).
2. **Eliminate Unreachable Defensive Branches:** Replace impossible `let Some(x) = arena.get(id) else { continue; }` skips on internally minted arena IDs with infallible accessors or `debug_assert!`.
3. **Remove Coupled Redundant Conditions:** Replace `if !v.is_empty() && v.iter().any(...)` (where `(F, T)` is impossible) with `if v.iter().any(...)`.
4. **Use Exhaustive Enums Over Mutually Exclusive Booleans:** Model mutually exclusive roles (`SessionRole::{Ebgp, IntraConfedEbgp, Ibgp, RrClient}`) as enums instead of independent booleans.

---

## 6. Initial 12 Realistic MC/DC Scenario Matrices

| # | Scenario Matrix | Realistic Topology & Decisions Covered |
|---:|---|---|
| 1 | `bgp_session_mcdc.json` | Dual-homed WAN edge (IOS + EOS + Junos): ASN, peer IP, VRF, MD5 auth, eBGP multihop TTL, `shutdown`, AF activation. |
| 2 | `bgp_bestpath_and_multipath_mcdc.json` | Dual-ISP edge + RR core: LocalPref, AS-path, Origin, MED (`missing-as-worst`), eBGP > Confed > iBGP, IGP cost, Router-ID, Peer-IP, independent eBGP/iBGP `maximum-paths`. |
| 3 | `bgp_export_and_loop_prevention_mcdc.json` | Multi-AS transit + confed core: `AS_PATH` loop vs `allowas-in`, RFC 1997 `NO_EXPORT`/`NO_ADVERTISE`/`NO_EXPORT_SUBCONFED`, RR/confed split-horizon, per-VRF local `NEXT_HOP` rejection. |
| 4 | `ospf_wan_edge_mcdc_matrix.json` | Multi-area campus/WAN (Area 0 + Stub + NSSA): area ID, mask, timers, MTU, network-type, `priority 0` DR election, NSSA translator role, `area-range override-metric`. |
| 5 | `redistribution_and_ad_mcdc.json` | Enterprise core bridging OSPF, EIGRP, Static, and BGP: custom BGP/OSPF ADs, `bgp redistribute-internal`, multi-ASN `redistribute eigrp`, route-map permit/deny. |
| 6 | `zone_firewall_negation_mcdc.json` | FortiOS + Junos SRX DMZ firewall: zone match, `(src ^ negate_src)`, `(dst ^ negate_dst)`, `(svc ^ negate_svc)`, stateful return bypass, FQDN/ISDB/L7 webfilter. |
| 7 | `acl_v4_v6_and_lo0_protect_re_mcdc.json` | Dual-stack edge router (IOS + Junos): IPv4/IPv6 ACLs, object-groups, TCP `established`, Junos `lo0.0` protect-RE host-bound vs transit traffic. |
| 8 | `nat44_nat66_twice_nat_mcdc.json` | Perimeter ASA + FortiOS + IOS NAT gateway: ASA 3-section Twice-NAT, FortiOS VIP/IPPool, IOS route-map NAT, NAT66 & L4 port forwarding. |
| 9 | `l2_vlan_stp_mlag_mcdc.json` | 3-switch campus distribution ring + MLAG access pair: admin-up, access/trunk, native VLAN, allowed-VLAN intersection, STP root/blocking, MLAG orphan port. |
| 10 | `evpn_vxlan_and_ipsec_mcdc.json` | Spine-leaf EVPN fabric (EOS + NX-OS) + branch IPsec/DMVPN hub-spoke: Type-2/Type-5 VNI/RT import-export, VTEP reachability, IKEv2/IPsec proposal & wildcard keyring. |
| 11 | `cloud_hybrid_routing_mcdc.json` | On-prem WAN router ↔ AWS TGW/DXGW/ENI + Azure VNet/UDR/NSG + GCP Cloud Router/Firewall: unidirectional `allowed_prefixes`, non-transitive peering, cloud firewall priorities. |
| 12 | `negative_and_malformed_inputs_mcdc.json` | Intentional fault suite (`require_identical_neutral_emit: false` on malformed entries): cyclic object-groups, undefined refs, invalid CIDRs, `EpistemicVerdict` downgrades. |

---

## 7. Phased Rollout

| Phase | Status | Deliverables | Stable CI Gate | Optional Local Nightly Check |
| :--- | :--- | :--- | :--- | :--- |
| **Phase 1: Runner v2 & Local MC/DC CLI** | **Completed** | Upgraded `declarative_scenarios.rs` with `perturbations`, `layer1_edges`, `cloud`, `external_bgp_announcements`, mandatory `NeutralConfig`-only identical emission check, and 5x multiplier (threshold = `2`). Added optional `./scripts/build.py mcdc` wrapper. | `90%` line (baseline) | First Tier A branch/MC/DC baseline report |
| **Phase 2: Decision Hygiene** | **Completed** | Refactored all 14 Tier A compound predicates (`<= 5` conditions), eliminated all 3 coupled redundant checks, and wired `scripts/check_decision_hygiene.py` into `./scripts/build.py lint`. | **`94%` line** | **`>= 90%` Tier A MC/DC** |
| **Phase 3: 12 Realistic Matrices + Broad Scenario Expansion + Batfish Import** | **Completed** | Authored all 12 mixed-vendor MC/DC matrices + 79 additional multi-vendor/OpenConfig/cloud/Clos/ISP/NFV/SD-WAN/NAC/Panorama/FortiManager scenarios (**91 scenarios total**), separated pure declarative JSON scenarios (`tests/declarative_scenarios/*.rs`) from low-level Rust unit/API invariants (`tests/engine_and_api_invariants.rs`), enforced dual CI coverage floors via `scripts/check_scenario_coverage.py` (re-baselined after MPLS/CSPF/TI-LFA, SRv6, and Management-Plane & Cross-Vendor Translation to **`>= 80.5%` pure declarative JSON** across the 6 modeling crates + **`>= 84.0%` combined** across all 8 Rust crates, plus per-crate floors), and synced 4 Batfish `.ref` scenarios into `testdata/scenarios/batfish_imported/` with `manifest.json` & sidecar overrides. | **`80.5%` pure JSON + `84.0%` combined + per-crate CI floors** | **`>= 96%` Tier A MC/DC** |
| **Phase 4: Lock In `>99%` on Stable CI** | **Next** | Close remaining uncovered lines via negative scenarios + targeted `proptest` suites for `hier_config_simd`, `BddArena`, and `RouteArena`. Ratchet stable CI workspace floor toward `--fail-under-lines 99` and pure JSON floor toward `~90%`. | **`>99%` Rust + Python** | **`>= 98%` Tier A MC/DC (local opt-in)** |
| **Phase 5: Integrated Cross-Layer Seam & Question-Confidence Gates** | **Planned** | Enforce semantic round-trip invariance (`Answer(Q, Raw) == Answer(Q, Emit(Lower(Raw)))`), exhaustive concrete ↔ symbolic witness replay across all symbolic questions (`BidirectionalReachability`, `SearchFilters`, `Minesweeper`), relational cross-question `proptest` laws, PyO3 scenario parity, reason-code provenance assertions, and scheduled `cargo-mutants` seam-mutation checks (see [Trust, Fidelity & Oracles Section 7](fidelity-and-oracles.md#7-integrated-cross-layer-testing-strategy-securing-the-seams-behind-question-answers)). | **Zero surviving seam mutants + 100% cross-engine parity** | **Containerlab real-NOS scenario oracle** |
