# Experimental: Vendor-Neutral Modeling, Topology & Verification

!!! warning "Experimental API"
    Everything documented under `docs/experimental/` corresponds to the
    `hier_config.experimental` Python namespace and its backing pure-Rust crates
    (`hier_config_ir`, `hier_config_codecs`, `hier_config_cloud`,
    `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions`,
    `hier_config_compliance`, `hier_config_viz`, `hier_config_server`,
    `hier_config_ui`, `hier_config_cli`).
    Importing `hier_config.experimental` emits a one-time
    `HierConfigExperimentalWarning` (silenceable via
    `HIER_CONFIG_SILENCE_EXPERIMENTAL=1` or Python's `warnings` module).
    APIs, schemas, and query columns in this section are actively evolving and
    may change between minor releases.

    For the stable core configuration remediation library (`HConfig`,
    `WorkflowRemediation`, platform drivers, config views, v3 compatibility),
    see the [User Guide](../user/getting-started.md).

---

## Why `hier_config.experimental` Exists

Core `hier_config` answers *"what CLI commands transform a running config into an intended config?"*

`hier_config.experimental` adds a **pure-Rust, offline, Batfish-analogous network modeling and verification engine** directly inside the same library—so you can answer *"what will this configuration change actually do to routing, firewall enforcement, NAT, and end-to-end reachability across the entire fleet?"* **before** pushing a single command.

```mermaid
flowchart LR
    I["Vendor CLIs (27+ Dialects)\n+ AWS / Azure / GCP JSON\n+ Operational Facts"] --> IR["NeutralConfig + ResidualConfig\n(Lossless Bidirectional IR)"]
    IR --> T["NetworkSnapshot\n(L1 / L2 / STP / L3 / Overlay Topology)"]
    T --> CP["Control-Plane Engine\n(OSPF / OSPFv3 / IS-IS / EIGRP / RIP / BGP / EVPN / Multicast)"]
    CP --> DP["Dual-Stack Dataplane\n(Concrete Traceroute + 336-Bit Symbolic ROBDD)"]
    DP --> Q["120+ Verification Questions\nStudio UI, REST, MCP & Audit Suites"]
```

---

## Core Capabilities Shipped Today

| Capability Pillar | What Is Implemented |
| :--- | :--- |
| **Three-Ring Lossless Vendor & Cloud Codecs + Provenance** | Lower raw configs into typed `NeutralConfig` + `VendorExtension` IR while preserving every unmodeled command in `ResidualConfig` for exact same-vendor round-tripping and fail-closed cross-vendor rendering (`to_hconfig(strict=True)`), with bidirectional Neutral Model ↔ Source CLI provenance citations. Covers all **14 built-in `Platform`s** (Cisco IOS/IOS-XE, NX-OS, IOS-XR, Arista EOS, Juniper Junos/SRX, Fortinet FortiOS, Aruba AOS-CX, HP ProCurve, VyOS, HP Comware5, Huawei VRP, Nokia SR Linux, Ruckus FastIron, Generic), **13+ standalone codecs** (Cisco ASA, Palo Alto PAN-OS, SCM JSON & Prisma SD-WAN ION YAML, Check Point, FRR/Cumulus/SONiC, Linux `ip`/`iptables`/`ip6tables`/`nftables`/`tc`, F5 BIG-IP & TMSH, A10 ACOS, HAProxy, Nokia SR OS, FASTPATH, MRV), Panorama/FortiManager inheritance flattening, and **public cloud** (`AWS`, `Azure`, `GCP`). |
| **Topology Synthesis & Operational Grounding** | Synthesizes Layer 1, Layer 2 (with explicit `BroadcastDomainBoundary` detection and per-VLAN RSTP/MSTP pruning), LAG/MLAG/vPC/VSX, HSRP/VRRP, Layer 3, GRE/IPsec/DMVPN, VXLAN/EVPN, inline NFV chains, and SD-WAN overlays. Optionally grounds topology with `OperationalFactBundle` (`LLDP`, `ARP`/`ND`, `MAC`, interface oper-state) and offline `RuntimeResolutions` (FQDN/ISDB). |
| **Multi-Protocol Control-Plane Convergence** | Fixed-point dirty-set convergence for Connected, Static (with dataplane-coupled object tracking), OSPFv2 (multi-area, stub, NSSA Type-7→Type-5 multi-ABR election, virtual links, area-ranges, custom ADs), OSPFv3, IS-IS (L1/L2), EIGRP (multi-ASN redistribution), RIP, eBGP/iBGP/MP-BGPv6 (route reflectors, confederations, add-path, RFC 5549, RFC 1997 community suppression, dynamic peers, VRF route-target leaking), EVPN Type-2/3/5, MPLS (`LDP`, `SR-MPLS`, `RSVP-TE`, `TI-LFA`), SRv6 (`uSID`), and IP/MPLS/BGP Multicast (`PIM`, `NG-MVPN` Types 1–7, `mLDP`, `RSVP-TE P2MP`, `BIER`, `EVPN SMET`). |
| **Dual-Stack Concrete & Symbolic Dataplane** | Full IPv4/IPv6 & VPNv4/VPNv6 symmetry across concrete `TracerouteEngine` (including L7 webfilter URL context and Junos `lo0` protect-RE) and a 3-layer symbolic engine (Complement-Edge ROBDD `BddArena`, 7-level Interval FDD, and Factored `DEC × Policy-AP` reachability). Evaluates ACLs (with recursive object-groups), stateful zone firewalls (including `src`/`dst`/`service` negation), NAT44/NAT66/NAT64/Twice-NAT/L4 port-forwarding, and PBR. |
| **120+ Questions, Auditors, Studio UI & MCP** | Tabular `AnswerTable` queries across `120+` questions (`routes`, `bgp_rib`, `evpn_rib`, `edges`, `ip_owners`, `lpm_routes`, `nat_rules`, `pbr_policies`, `bgp_session_compatibility`, `ospf_session_compatibility`, `isis_edges`, `reachability`, `traceroute`, `multicast_*`, `mpls_*`, `srv6_*`, `detect_loops`, `multipath_consistency`, `filter_line_reachability`, `search_filters`, `compare_filters`, `prefix_tracer`, `neutral_query`), DHCP & management-service reachability, cryptographic posture & X.509 certificate auditing, pure-Rust route-policy analysis (`search_route_policies`, `compare_route_policies`), declarative `NetworkAuditSuite`, `WorkflowRemediation.differential_reachability()`, plus the pure-Rust [CLI (`hcfg`)](../user/cli.md) and single-port **Studio UI, REST/OpenAPI 3.1 & MCP Server** (`hier_config_ui` / `hier_config_server`). |
| **Closed-Loop Compliance & Safe Prune** | End-to-end **Semantic Compliance Workflows** (`hcfg compliance`) evaluating the Compliance Diamond (`running`, `future`, `intended`, `post_rollback`), stepwise `S_0..S_k` intermediate trajectory hazard checks, tag-domain confinement contracts, and Phase 5 topological safe reordering. Equivalence-proven **Safe Prune** (`hcfg prune`) detects and decommissions dead config (`unused_structures`, `shadowed_rules`, `orphan_vlans`) with minimal vendor CLI remediation and exact rollback. |
| **PCI DSS & Purdue Segmentation Proofs** | Zone-and-conduit policy verification (`hcfg segmentation`, `POST /api/v1/snapshots/{id}/segmentation`, MCP `segmentation_audit`): exhaustive dual-stack and `N-1` isolation proofs with counterexamples (`PCI DSS 11.4.5`), Purdue `L0–L5` / `L3.5 IDMZ` / cell / `SIS` conduit laws, three-tier PCI scope with a Scope-Reduction Optimizer, expired-conduit prune packs, signed evidence bundles, the `compliance` topology lens, and a requirement-level [traceability register](verification/pci-purdue-traceability.md). |
| **Offline Credential Hygiene & AEAD** | Equality-preserving `$HC_HMAC$` redaction, keyed `$HC_ENC$` authenticated encryption/decryption, and `scan-secrets` CI gates (`hcfg redact`, `encrypt`, `decrypt`, `scan-secrets`) enforced consistently across CLI, REST, MCP, and Python `hier_config.experimental`, alongside zero-PII `ResidualAgentBundle` diagnostic exports. |
| **Epistemic Trust & Fleet Scale** | Never silently drops unmodeled syntax: `UnknownsLedger`, `NetworkSnapshot.modeling_coverage()`, and path-scoped `EpistemicVerdict` (`Proven` / `Conditional` / `Unverifiable`) surface exactly how much of each traversed device is modeled. Demand-driven `LazySnapshot` + content-addressed `.hier_index` sidecars (`hcfg index`), portable `fearless_simd` kernels, `LoweringMode::ActiveOnly`, `FleetPolicyStore` interning, and `RouteArena` + `SharedRibCache`/`SharedFibCache` scale to **5,000-device** fleets in sub-second warm query times and under 1 GiB dataplane RAM (see [Performance & Scale Benchmarks](benchmarks.md)). |

---

## Quick Start (Python)

```python
from hier_config import Platform, get_hconfig
from hier_config.experimental import (
    Flow,
    NetworkAuditSuite,
    NetworkSnapshot,
    NeutralConfig,
)

r1_hc = get_hconfig(Platform.CISCO_IOS, "hostname r1\ninterface GigabitEthernet0/0\n ip address 10.0.12.1 255.255.255.252\n")
r2_hc = get_hconfig(Platform.CISCO_IOS, "hostname r2\ninterface GigabitEthernet0/0\n ip address 10.0.12.2 255.255.255.252\n")

# 1. Lower to vendor-neutral IR (lossless same-vendor round-trip + secret redaction)
r1_neutral = NeutralConfig.from_hconfig(r1_hc)
r2_neutral = NeutralConfig.from_hconfig(r2_hc)

# 2. Build a multi-device snapshot and run verification questions
snap = NetworkSnapshot()
snap.add_device("r1", r1_neutral)
snap.add_device("r2", r2_neutral)

routes = snap.routes(nodes=["r1"])
traces = snap.traceroute(
    start_node="r1",
    flow=Flow(src_ip="10.0.12.1", dst_ip="10.0.12.2", ip_protocol="tcp", dst_port=443),
)

# 3. Run declarative audit assertions
suite = NetworkAuditSuite().no_loops().no_undefined_references().no_shadowed_filters()
report = suite.run(snap)
assert report.passed
```

---

## Documentation Map

### Guides
- [Use Cases & Cookbook](use-cases.md) — End-to-end Python and Rust recipes for
  model-driven generation, hybrid templates, brownfield remediation,
  cross-vendor conversion, and CI/CD gating.
- [Pure-Rust CLI (`hcfg` / `hier-config`)](../user/cli.md) — Standalone CLI
  reference covering remediation, `hcfg compliance`, `hcfg prune`, credential
  redaction/AEAD, Three-Ring IR, `.hier_index` sidecars, verification, and
  embedded Studio/MCP servers.
- [Service, Studio UI & MCP](service-ui-and-mcp.md) — Reachability Studio UI,
  6-lens Topology Canvas, 3-Pane Provenance Explorer, uncapped transit-cone
  hydration, REST / OpenAPI 3.1, SARIF v2.1.0, and MCP tools.
- [Vendor-Neutral Configs](vendor-neutral-configs.md) — Bidirectional lowering
  (`NeutralConfig`), lossless same-vendor round-tripping via `ResidualConfig`,
  cross-vendor translation, provenance citations, and secret redaction.
- [Network Analysis](network-analysis.md) — Multi-device `NetworkSnapshot`
  topology synthesis, control-plane convergence, concrete/symbolic dataplane
  verification, FQDN/ISDB runtime resolutions, and `NetworkAuditSuite`.
- [Comparison with Batfish](batfish-comparison.md) — Feature, architecture, and
  benchmark comparison against Batfish.
- [Performance & Scale Benchmarks](benchmarks.md) — Empirical wall-time, RSS
  memory, and Batfish head-to-head scale benchmarks up to 5,000 devices.

### System Architecture
- [System Architecture Overview](architecture/index.md)
- [Memory & Data Structures](architecture/memory-and-data-structures.md)
- [3-Layer Symbolic Engine](architecture/symbolic-engine-architecture.md)
- [Unified Traceroute Engine](architecture/traceroute-engine-architecture.md)
- [Question Engine & Batch Planner](architecture/question-engine-and-batch-planner.md)

### Verification & Operations
- [Dev Loop, Secrets, Facts & GitOps](verification/dev-loop-facts-secrets-and-gitops.md)
- [Trust, Fidelity & Oracles](verification/fidelity-and-oracles.md)
- [Identity, Policy & Compliance](verification/identity-policy-and-security.md)
- [PCI DSS v4.0 & Purdue OT Segmentation](verification/pci-and-purdue-segmentation.md)
- [Least-Privilege Policy Synthesis](verification/excess-reachability-and-policy-synthesis.md)
- [Resilience & Recovery Timing](verification/resilience-and-recovery-timing.md)
- [Safe Changes & Agent Gating](verification/safe-changes-and-agent-gating.md)
- [Scenario-Driven MC/DC Testing Plan](verification/mcdc-scenario-testing-plan.md)

### Roadmap & Future Designs
- [Roadmap Overview](roadmap/index.md)
- [Master Prioritized Backlog](roadmap/prioritized-master-backlog.md)
- [Commercial Parity & Enterprise Gaps](roadmap/forward-parity-and-enterprise-gaps.md)
- [Semantic Compliance Workflows](roadmap/neutral-compliance-workflows.md)
- [Semantic Config Tagging & Explorer](roadmap/semantic-tag-explorer-and-remediation.md)
- [Interface Roles & Profiles](roadmap/interface-roles-and-profiles.md)
- [Pure-Rust CLI](roadmap/rust-cli.md)
- [Priority 1 Implementation Roadmap](roadmap/priority-one-roadmap.md)
- [Remaining Batfish Parity Backlog](roadmap/batfish-remaining-parity-backlog.md)
- [Batfish Open Issues Catalog](roadmap/batfish-open-issues.md)
