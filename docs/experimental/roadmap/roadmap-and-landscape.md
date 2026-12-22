# Phased Adoption Roadmap, Operator Vertical Matrix & Comparable Systems

Introducing formal network verification succeeds when **trust is earned incrementally**—starting in read-only advisory mode backed by live operational oracles before gating changes or enabling agent autonomy—and when roadmap priorities align with the distinct failure modes of **Enterprises**, **Critical/Industrial Infrastructures**, **Service Providers**, and **Hyperscalers**.

For the unified engineering execution order across all five waves, see the [Master Prioritized Backlog](prioritized-master-backlog.md) and [Priority 1 Implementation Roadmap](priority-one-roadmap.md).

---

## 1. Five-Phase Gated Adoption Roadmap

Each phase delivers standalone operational value and requires passing an explicit **objective gate** before expanding scope:

| Phase | Core Capabilities | Primary Deliverable | Exit Gate |
|---|---|---|---|
| **Phase 1: Trust the Model** | State-rich config backups (LLDP, ARP/MAC, live RIBs), BMP `Loc-RIB` oracle checks, Unknowns Ledger | Automated weekly network risk & drift report | Modeled routing matches live RIB/BMP within agreed fidelity threshold across pilot scope |
| **Phase 2: Gate Every Change** | Git PR & Terraform plan verification (including NGFW/SCM plans), MOP impact contracts, cryptographic verification receipts | Automated pre-merge & pre-push verification gates | Measurable reduction in change failure rate and peer-review lead time vs. baseline |
| **Phase 3: Prove Resilience** | Min-cut failure analysis (ARC), SRLG shared-fate modeling, post-failure asymmetric firewall checks, Recovery-Time SLOs | Service resilience scorecard & bottleneck remediation fixes | Critical business services meet declared Recovery SLO targets |
| **Phase 4: Prove Segmentation** | Identity/SGT/User-ID BDD variables, multi-layer effective policy composition, NAC fail-open modeling, snapshot-bound compliance proofs | Continuous audit evidence artifacts & least-privilege tightening | Snapshot-bound proof artifacts accepted in internal/external compliance audits |
| **Phase 5: Earned Autonomy** | Safe multi-step ordering (Snowcap), model-predicted post-checks, agent-executed maintenance windows, generative site design & verified migrations | Automated low-risk maintenance & self-healing inside proven envelopes | Sustained post-check accuracy threshold met per automated change class |

---

## 2. Operator Vertical Challenges & `hier_config` Capability Mapping

Different network operators face fundamentally different regulatory, economic, and physics constraints. The roadmap deliberately pairs shared core primitives with vertical-specific verifiers:

| Operator Archetype | Top Real-World Pain Points | Key `hier_config` Capabilities (Shipped & Roadmap) |
|---|---|---|
| **Regulated & Distributed Enterprises**<br>*(Retail, Banking/Payments, Healthcare, Higher Ed)* | • **PCI-DSS 4.0.1 / HIPAA / DORA / SOX** audit prep, 3-tier `Connected-to` scope creep, IPv6 shadow bypasses, stateless `TCP established` ACL masquerades, & 6-month `Req 1.2.7` rule reviews<br>• Multi-decade dead ACL/route-map bloat exhausting switch TCAM<br>• Store/branch **metered LTE/5G** overages & POS timeouts during WAN failover; `CAPWAP` WLC tunnel blackholes<br>• M&A / partner extranet RFC 1918 `10/8` collisions & campus/DC east-west micro-seg (`Arista MSS`, `Junos GBP`, `TrustSec`) | • **Shipped:** 27+ vendor codecs, `hcfg` CLI, `$HC_HMAC$` credential service, Reachability Studio, `StructureGraph` unused detection, Prisma SD-WAN ION, DHCPv4/v6 & device-service reachability, `Crypto Hygiene` auditor (`CryptoPostureQuestion`)<br>• **Wave 1–2:** `Safe Prune` (`1.4`), **[3-Tier PCI Scope Graph, Dual-Stack `Req 11.4.5` & QSA Evidence Engine (`2.11`)](../verification/pci-and-purdue-segmentation.md)**, **Metered-Backup & `CAPWAP` Verifier (`2.12`)**, `NQE-Lite` (`2.4`)<br>• **Wave 4:** Extranet Twice-NAT Collision Simulator (`4.2`), **Identity/Group-Tag BDDs (`4.8`) & Switch-Fabric Micro-Seg (`Arista MSS-G/MSS-FW`, `Junos VXLAN-GBP & Standalone Micro-Seg Filter`, `Cisco SGACL`, `Aruba UBT`, `4.9`)** |
| **Industrial / OT & Financial Trading Venues**<br>*(Manufacturing, Utilities/Grid, Cold-Chain, Exchanges)* | • **`IEC 62443` Purdue Model** (`L0–L2` per-`cell_id` ↔ `L3` ↔ mandatory non-transit `L3.5 IDMZ` ↔ `L4/L5` IT, `SIS` write-lock, dual-homed EWS bypasses, `PROFINET`/`Modbus` DPI & `MRP`/`PRP` rings)<br>• **`NERC-CIP-005`** Electronic Security Perimeter (ESP) & port/service justification evidence<br>• **A/B Multicast Market-Data** shared-fate bugs violating exchange disjointness or leaking paid feeds | • **Shipped:** Full `PIM`/`IGMP`/`MSDP`/`NG-MVPN`/`BIER` multicast engine & L2/STP boundary isolation<br>• **Wave 1–3:** Plant-safe zero-blip `S_0..S_k` gate (`1.3`), **[Purdue `L0–L5` / `IDMZ` / Cell & Dual-Homed Bypass Engine (`2.11`)](../verification/pci-and-purdue-segmentation.md)**, **A/B Multicast Feed Disjointness (`2.12`)**, SRLG min-cut (`3.4A`) & Recovery SLOs (`3.4B`)<br>• **Wave 4:** **Deep OT Fieldbus (`PROFINET`/`GOOSE`), `Modbus`/`CIP`/`S7` DPI, `MRP`/`PRP` Rings & `SL-T` Grading (`4.5`)** |
| **Service Providers, Telcos, MSOs & IXPs**<br>*(Tier-1/2 Transit, Regional Fiber, 5G Mobile Backhaul)* | • Customer BGP route leaks, stale **IRR `AS-SET` / PeeringDB** prefix filters, and missing **`RPKI ROV` / `MANRS`** controls<br>• Customer **`RTBH` (`:666`) / `BGP FlowSpec`** rules blackholing wider than `/32` or unauthorized prefixes<br>• Fat-fingered **Route-Target (`RT`)** cross-tenant `L3VPN` leaks, Inter-AS Option A/B/C label breaks, **5G `PTP`/`SyncE`** timing loops, & **`CGNAT` PBA** exhaustion | • **Shipped:** `MPLS`/`LDP`/`SR-MPLS`/`RSVP-TE`/`SRv6 uSID` + `TI-LFA`, `NG-MVPN`, `NAT64`, `BmpFeedIngestor`<br>• **Wave 2:** BMP live `Adj-RIB-In` & `Loc-RIB` oracle (`2.2`), **Peering Security (`MANRS`/`RPKI`/`IRR` & `RTBH`/`FlowSpec` Guardrails, `2.13`)**<br>• **Wave 3:** **Multi-Tenant VPN `RT` Contagion, `Flex-Algo`, `PTP`/`SyncE` Timing & `CGNAT` Verifier (`3.9`)** |
| **Hyperscalers, Neo-Clouds & AI/GPU Operators**<br>*(Multi-Stage Clos, Bare-Metal Cloud, LLM Training Clusters)* | • **Clos Valley-Free Violations** (`T0/T1` acting as transit between `T2` spines during link cuts, melting ToR uplinks)<br>• **AI/ML GPU Rail Mis-Cabling** (`rail-k` NIC plugged into `Rail-j` leaf, cutting `AllReduce` busbw by 40%) & **`PFC` Cyclic-Buffer-Dependency (`CBD`)** pause-storm deadlocks<br>• Bare-metal **DPU/SmartNIC (`SONiC DASH`/`OVN`)** host-edge blind spots & `100k–1M`-device commit rates | • **Shipped:** RFC 7938 unnumbered IPv6/`RFC 8950` BGP, `SONiC`/`FRR`/`EOS`, `AWS`/`Azure`/`GCP`, `FleetRoutingSkeleton`<br>• **Wave 3:** ECMP Hash-Polarization & RoCEv2 `PFC`/`ECN` (`3.7`), **Clos Valley-Free (`RCDC`), `SONiC TSA/TSB` & GPU Rail/PFC Deadlock Verifier (`3.10`)**, Git `LazySnapshot` (`3.1`)<br>• **Wave 4–5:** **DPU/SmartNIC Host Offload (`4.4`)**, K8s `Calico`/`Cilium` (`4.1`), `1M`-Device Shards (`5.5`) |

---

## 3. Executive Value Pillars, Metrics & Risk Register

### Three Core Value Pillars
1. **Fewer Self-Inflicted Outages:** Catch broken routing, shadowed rules, asymmetric firewall drops, and hidden single points of failure before changes touch production.
2. **Faster Delivery Without Linear Headcount Growth:** Replace hours of manual MOP/ACL peer review and after-hours troubleshooting with sub-second mathematical checks embedded in existing CI/CD workflows.
3. **Risk You Can Prove:** Replace point-in-time screenshots and tribal knowledge with continuous, snapshot-bound proofs of segmentation, compliance, and failover readiness.

### Measurable Operational KPIs
- **Change failure rate** (network changes causing rollback or incident)
- **Change lead time** (PR open to safe production deployment)
- **After-hours maintenance hours** (manual window duration and emergency escalations)
- **Recovery SLO attainment** (% of critical services proven to meet failover budgets)
- **Mean time to root cause (MTTR)** (accelerated by Routing Time Machine & Network Bisect)
- **Audit preparation hours** (manual evidence gathering vs. continuous snapshot proofs)
- **Downtime avoided per dollar** (availability-economics ranking for circuit/hardware spend)

### Key Risks & Mitigations

| Risk | Mitigation Strategy |
|---|---|
| **Model inaccuracy / vendor quirks** | Start in advisory mode; continuously self-check against BMP/live RIBs and Containerlab real-NOS oracles; surface unmodeled lines via the Unknowns Ledger. |
| **Low engineering adoption** | Meet engineers inside existing tools (Git PR checks, Terraform plans, CI pipelines, editor LSP, chat/MCP) rather than forcing a separate portal. |
| **Full topology map as a high-value security target** | Keep deployment strictly internal with least-privilege RBAC, default secret redaction (`SecretValue`), and anonymized corpora (`netconan`-style) for dev/CI testing. |
| **Build vs. buy scrutiny** | Benchmark objectively on latency, memory, coverage, and TCO against commercial network digital twins (e.g., Forward Networks) during Phase 1 pilot. |
| **Key-person / bus-factor dependency** | Require multiple maintainers, clear crate boundaries, independent test suites, and automated corpus regression gates. |
| **Platform / feature coverage gaps** | Prioritize new codecs and protocol features objectively from Unknowns Ledger traffic and blast-radius rankings rather than ad-hoc requests. |

---

## 4. Comparable Systems & Key Differentiators

### Industry Landscape

| Category | Notable Systems | Primary Focus |
|---|---|---|
| **Commercial Digital Twins** | **Forward Networks** (closest commercial match: twin, change verification, agent gating), **IP Fabric**, **Juniper Apstra**, **Cisco NAE** | Turnkey enterprise discovery, intent assurance, and path/posture dashboards |
| **Open Source** | **Batfish** (JVM-based multi-vendor analysis engine) | Offline configuration parsing, IBDP control-plane simulation, and BDD reachability |
| **Hyperscaler Internal Systems** | **Alibaba** (*Hoyan* fidelity tuning, *Jingubang* traffic load), **Microsoft** (*Lightyear* modular BGP, *RCDC*, *CrystalNet*), **AWS** (*Tiros* / VPC Reachability Analyzer), **Meta** (*Netcastle* testing), **Google** (*CrossCheck* WAN input validation) | Hyperscale continuous verification, modular contract proofs, and live-oracle fidelity calibration |

### What Differentiates a `hier_config`-Backed Twin
1. **Closed-Loop Remediation & Rollback:** Unlike read-only verification tools, `hier_config` pairs symbolic verification directly with lossless `ResidualConfig` preservation and `WorkflowRemediation`—generating minimal, idempotent vendor CLI fixes and exact rollback commands from verified `NeutralConfig` mutations.
2. **Recovery-Time Chain Modeling:** Connects static failover topology with protocol timer chains (BFD, SPF, MRAI, LFA/PIC) and live telemetry to verify quantitative Recovery SLOs, not just steady-state reachability.
3. **Sub-100ms Embeddable Rust Performance:** Runs natively in tens of milliseconds and tens of megabytes of RAM (orders of magnitude faster and leaner than JVM-based twins), making tight CI gates, interactive editor LSP diagnostics, WASM browser sandboxes, and counterexample-guided AI agent synthesis loops practical.
4. **One Owned, Extensible Model Across Domains:** Unifies traditional network gear (Cisco, Arista, Juniper, FortiOS, etc.), Linux hosts (`ip rule`/`nftables`/`tc`), load balancers, inline NFV/SD-WAN, and cloud/Kubernetes policy plans under one open, inspectable Rust IR.
