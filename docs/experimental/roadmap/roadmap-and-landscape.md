# Phased Adoption Roadmap, Value Framework & Comparable Systems

Introducing formal network verification into an enterprise succeeds when **trust is earned incrementally**—starting in read-only advisory mode backed by live operational oracles before gating changes or enabling agent autonomy.

For the concrete initial engineering execution plan (crate targets, acceptance criteria, and explicit Phase 2+ deferrals for `hier_config.experimental` v4), see the [Priority 1 Implementation Roadmap](priority-one-roadmap.md).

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

## 2. Executive Value Pillars, Metrics & Risk Register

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

## 3. Comparable Systems & Key Differentiators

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
