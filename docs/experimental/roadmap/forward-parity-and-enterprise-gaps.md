# Commercial Digital-Twin Parity, Enterprise Gaps & Artifact Sufficiency

While [Comparison with Batfish](../batfish-comparison.md) benchmarks `hier_config` against open-source offline configuration verification, commercial enterprise digital twins—most notably **Forward Networks (Forward Enterprise)**—target a broader operational envelope: combining static configuration modeling with live operational-state collection, software-defined data-center/WAN controllers, cloud-native container micro-segmentation, IP/MPLS multicast, vulnerability exposure, and an ad-hoc network query language (**NQE**).

This document expands on every capability gap between `hier_config` today and commercial digital-twin platforms, defines how each capability composes cleanly onto `hier_config`'s downstream Rust crates (`hier_config_{ir,codecs,topology,dataplane,questions,cloud}` without touching `hier_config_core`), and provides an **empirical artifact-sufficiency assessment** across the repository's `1,161` existing fixture and corpus files.

---

## 1. Architectural Philosophy: Config-Derived Truth vs. Observed Operational Twin

Commercial platforms and `hier_config` start from opposite—and complementary—ends of the verification spectrum:

| Dimension | Commercial Live Digital Twins (e.g., Forward Enterprise) | `hier_config` Today | Target `hier_config` Convergence |
| :--- | :--- | :--- | :--- |
| **Primary Source of Truth** | **Observed operational state** polled continuously via SSH, NETCONF/gNMI, SNMP, and controller APIs (`RIB`/`FIB`, `ARP`/`ND`, `MAC`, `STP`, `LLDP`, ACL hit counters) alongside `running-config`. | **Configuration-derived simulation**: computes `Loc-RIB`, `FIB`, `LFIB`, `EVPN`, and symbolic ROBDDs from first principles out of static configs (plus optional `BMP` feeds and topology JSON). | **Dual-Engine Hybrid Grounding**: keep zero-credential offline CI/CD simulation primary, while ingesting optional **`OperationalStateBundle`** snapshots to run **Observed-Mode Path Search** and **Simulated-vs.-Observed Drift Classification**. |
| **Pre-Change & Remediation Loop** | Primarily **read-only assurance** and post-collection path/posture analysis; does not synthesize minimal vendor CLI remediations or lossless cross-vendor translations. | **Closed-loop read/write engine**: pairs ROBDD verification with `ResidualConfig` preservation, `WorkflowRemediation` minimal diffs, rollback generation, and cross-vendor translation. | Preserve `hier_config`'s closed-loop remediation and sub-second embeddable Rust/Python speed as permanent differentiators. |
| **Query Extensibility** | General-purpose, typed functional query language (**NQE**) over the normalized network schema with 1,000+ compliance/posture checks. | Catalog of **`120+` compiled Rust/PyO3 `Question` structs** plus schema-driven `NeutralQueryQuestion` (`neutral_query` path/regex/distinct fleet queries). | Add **NQE-Lite Declarative Query & Rule DSL** (typed comprehension DSL / SQL virtual tables) + **Grounded NL-to-Query Co-Pilot** for zero-compile custom compliance and inventory queries. |

---

## 2. Deep Dive into the Eight Capability Gaps

### Gap 1 — Rich IP, MPLS & BGP Multicast (`PIM`, `IGMP`/`MLD`, `MSDP`, `NG-MVPN`, `mLDP`, `RSVP-TE P2MP`, `BIER`, `EVPN SMET`)

- **Why it matters:** Financial trading fabrics, media/broadcast networks, defense enclaves, industrial/OT networks, and service-provider cores depend heavily on multicast. Unlike unicast forwarding (which selects a single next-hop or ECMP group toward a destination), multicast builds **reverse-path-validated (`RPF`) `1-to-N` replication trees** (`(*,G)` shared trees, `(S,G)` shortest-path trees, and MPLS/VXLAN provider tunnels) where a single missing interface flag, RP mismatch, or unicast/multicast route divergence silently blackholes receivers or causes duplicate traffic storms.
- **What commercial twins model:** `PIM-SM`/`SSM`/`Bidir`/`DM`, `IGMPv1/v2/v3` & `MLDv1/v2` snooping, Static/`Auto-RP`/`BSR`/`Anycast-RP` + `MSDP`, `RPF` checks, and `MVPN` / `VXLAN` underlay replication.
- **How `hier_config` models it (Shipped):** Full multi-layer multicast control and replication-tree engine spanning native IPv4/IPv6 `PIM`, **BGP Next-Generation MVPN (`RFC 6513` / `RFC 6514` Route Types 1–7)**, **MPLS P2MP transport (`mLDP RFC 6388` + `MoFRR RFC 7431`, `RSVP-TE P2MP RFC 4875`, `SR Tree-SID RFC 9524`, `BIER RFC 8279`)**, and **EVPN Selective Multicast (`RFC 9251` Type-6 `SMET` + `OISM RFC 9572`/`9625`)**.
  - *Archived execution plan:* `docs/plans/archived/multicast-mpls-bgp-mvpn.md`.

---

### Gap 2 — Live Operational-State Ingestion & Three-Way Drift Reconciliation (`OperationalStateBundle`)

- **Why it matters:** Static config simulation proves what *should* happen if every peer is up, every hardware table programs cleanly, and external peers advertise expected routes. During live incidents—fib-programming exhaustion, silent transceiver degradation, stuck BGP `Active` sessions, asymmetric ARP/MAC aging, or external ISP route shifts—operators need to trace what the hardware is *currently* forwarding and pinpoint **where runtime state diverged from config intent**.
- **Proposed `hier_config` design (`hier_config_ir`, `hier_config_codecs`, `hier_config_dataplane`, `hier_config_questions`):**
  1. **Vendor-Neutral `OperationalStateBundle` Schema:**
     - `live_fib`: `(node, vrf, prefix) -> Vec<LiveNextHop { iface, next_hop_ip, mpls_labels, vni, protocol_source }>`.
     - `live_neighbors`: `ARP` / IPv6 `ND` caches, `MAC` forwarding tables (`(vlan, mac) -> port`), `LLDP`/`CDP` physical neighbors, and `STP` port roles/states (`Forwarding`, `Blocking`, `ErrDisabled`).
     - `live_sessions`: `BGP`, `OSPF`, `IS-IS`, `LDP`, `PIM`, and `BFD` operational session states, uptime, and prefix counters.
     - `acl_counters` & `interface_counters`: rule hit counts (feeding [Least-Privilege Policy Synthesis](../verification/excess-reachability-and-policy-synthesis.md)), drops, CRC/FCS errors, and optical `Rx/Tx` dBm levels.
     - `inventory`: chassis model, NOS version string, serials, linecards, and installed feature licenses.
  2. **Multi-Format State Parsers (Offline Bundle Ingestion, Zero Live SSH Required):**
     - Ingest structured **OpenConfig gNMI / RESTCONF JSON**, vendor JSON CLI outputs (`show ip route vrf all | json` on EOS/NX-OS, `| display json` on Junos, `sr_cli` JSON on SR Linux), and normalized TextFSM / NTC-Templates JSON dumps packaged alongside configs in a snapshot directory or `.zip`/`.tar.zst` archive.
  3. **Dual-Mode Dataplane Evaluation (`DataplaneMode::Simulated | Observed | Reconciled`):**
     - `Simulated`: existing pure config-to-FIB engine.
     - `Observed`: builds `Dataplane` directly from `live_fib` + `live_neighbors` + configured ACL/NAT/firewall tables so `traceroute()` and symbolic ROBDD `reachability()` answer against *actual* live forwarding state.
     - `Reconciled` (`StateDriftQuestion`): diffs `Simulated` vs. `Observed` FIBs, sessions, and L2 topologies, classifying every discrepancy into **Config Residual / Unmodeled Knob**, **Link / Peer Operational Fault**, **External Route Injection**, or **Hardware / FIB Programming Drift**.

---

### Gap 3 — Data-Center SDN Controller Fabrics (`Cisco ACI` & `VMware NSX-T`)

- **Why it matters:** Large enterprise data centers frequently run policy-driven controller fabrics where individual leaf/hypervisor CLI configs either do not exist or are machine-generated artifacts of a central policy graph:
  - **Cisco ACI (`APIC`):** Forwards and filters via Tenants (`fvTenant`), VRFs (`fvCtx`), Bridge Domains (`fvBD`), Endpoint Groups (`fvAEPg`), External EPGs (`l3extInstP` / `L3Out`), Taboo/Standard Contracts (`vzBrCP`), Subjects, and Filters (`vzFilter` / `vzEntry`), compiled into VXLAN + `pctag` (`sclass`/`dclass`) zoning rules.
  - **VMware NSX-T:** Routes across `Tier-0` (north-south BGP/ECMP) and `Tier-1` (east-west) Logical Routers, Overlay Logical Segments (`GENEVE`), Edge NAT, and **Distributed Firewall (`DFW`)** micro-segmentation sections (`Emergency`, `Infrastructure`, `Environment`, `Application`) scoped via dynamic `Group` tag/VM-name membership expressions and `Applied-To` vNIC sets.
- **Proposed `hier_config` design (`hier_config_codecs::aci_codecs`, `hier_config_codecs::nsx_codecs`, `hier_config_dataplane`):**
  - Parse exported APIC configuration JSON/XML (`polUni` subtree) and NSX-T Policy API JSON (`/policy/api/v1/infra`) into `NeutralConfig` logical routers/switches + symbolic `SecurityGroupTag` (`pctag` / NSX `Group` ID) BDD variables (reusing the identity-BDD design in [Identity, Policy & Compliance](../verification/identity-policy-and-security.md)).
  - Stitch ACI `L3Out` BGP/OSPF handoffs and NSX `Tier-0` physical uplinks seamlessly into physical leaf/core `NeutralConfig` nodes so a single `traceroute()` or `reachability()` query traces VM-to-VM across NSX DFW → physical ToR → ACI EPG contract → WAN firewall.

---

### Gap 4 — Cloud-Native Kubernetes, CNI (`Calico` / `Cilium`) & Service-Mesh Policy Stitching

- **Why it matters:** Enterprise traffic rarely terminates at a router SVI or cloud subnet—it terminates at a Kubernetes `Pod` or `Service` (`ClusterIP`, `NodePort`, `LoadBalancer`, `Gateway API` / `Ingress`) governed by stacked CNI micro-segmentation policies. Without CNI modeling, path verification goes blind at the worker node's `eth0`.
- **Proposed `hier_config` design (`hier_config_cloud::k8s`, `hier_config_codecs`):**
  1. **Kubernetes Core Networking Ingestion:** Parse `Node`, `Namespace`, `Pod` (labels + `podIP`/`hostNetwork`), `Service`, `EndpointSlice`, and `HTTPRoute`/`Ingress` YAML/JSON manifests.
  2. **Three-Dialect CNI Policy Lowering into Symbolic Label-BDDs:**
     - Standard **`networking.k8s.io/v1 NetworkPolicy`** (`podSelector`, `namespaceSelector`, `ipBlock` CIDR exceptions, default-isolate-on-select semantics separately for `Ingress` and `Egress`).
     - **Project Calico** `NetworkPolicy` & `GlobalNetworkPolicy` (ordered numeric `order` tiers, explicit `Allow` / `Deny` / `Log` / `Pass` actions, boolean selector expressions, and `HostEndpoint` node-level rules).
     - **Cilium** `CiliumNetworkPolicy` & `CiliumClusterwideNetworkPolicy` (eBPF endpoint label selectors, FQDN/DNS rules, and L4/L7 HTTP method/path metadata projections).
  3. **Underlay Stitching:** Connect K8s nodes to physical ToR switches (BGP-on-the-host via Calico/Cilium BGP Control Plane / MetalLB FRR) or AWS EKS / Azure AKS / GCP GKE VPC subnets already modeled in `hier_config_cloud`.

---

### Gap 5 — Vendor-Specific SD-WAN & SASE Controller Ecosystems

- **Why it matters:** While `hier_config` already models generic SD-WAN tunnel overlays and SLA path selection (`crates/hier_config_ir/src/nfv_sdwan.rs` and `crates/hier_config_dataplane/src/nfv_sdwan.rs`), enterprise deployments store centralized routing, topology (hub-and-spoke, mesh, regional hubs), App-Route SLA policies, and Direct Internet Access (`DIA`) / SASE breakout rules in proprietary controller schemas:
  - **Cisco Catalyst SD-WAN (Viptela `vManage`):** OMP (`Overlay Management Protocol`) `vRoutes`, `TLOCs` (color, encap IPsec/GRE, restrict flag, preference, weight), centralized control policies (topologies), data policies, and App-Route policies, plus IOS-XE `sdwan` autonomous/controller CLI blocks.
  - **VMware VeloCloud / Broadcom SD-WAN:** Business Policies, Dynamic Multipath Optimization (`DMPO`), Edge-to-Gateway vs. Edge-to-Edge tunnels, and Cloud VPN handoffs.
  - **HPE Aruba EdgeConnect (`Silver Peak`):** Business Intent Overlays (`BIO`), tunnel bonding, and breakout priority lists.
  - **Palo Alto Prisma SD-WAN (`ION`) & Prisma Access / Zscaler SASE:** **Prisma SD-WAN (`ION`) SCM YAML site exports are now shipped** (`paloalto_ion_codecs.rs`, `paloalto_ion_scm_sdwan_mcdc.json`); remaining SASE scope covers Prisma Access service-connection IPsec tunnels, security processing nodes, and cloud-SWG/ZTNA policy enforcement hops.
- **Proposed `hier_config` design:** Build remaining vendor-specific controller JSON/CLI frontend codecs (`viptela_codecs.rs`, `velocloud_codecs.rs`, `prisma_sase_codecs.rs`) that lower OMP TLOCs, centralized topology filters, and DIA/SASE service-chaining policies directly into an enriched `NfvSdwanConfig` IR + BGP/OMP control-plane solver.

---

### Gap 6 — Declarative Network Query Engine (`NQE-Lite`) Over `NeutralConfig` & `Dataplane`

- **Why it matters:** Forward Networks' **NQE** turns the normalized network twin into an open programmable database: security and platform teams write concise, strongly typed declarative queries (e.g., *"List all internet-facing interfaces without an inbound ACL or uRPF"*, *"Verify every BGP peer in AS 65001 uses TCP-AO/MD5 and max-prefix <= 5000"*, *"Check DISA STIG / CIS benchmark controls across 14 vendors"*) without modifying engine source code or recompiling binaries.
- **Proposed `hier_config` design (`hier_config_questions::nqe`):**
  - Embed a fast, sandboxed, deterministic query evaluator over `NeutralConfig`, `ManagementConfig`, `VendorExtension`, `Topology`, `Dataplane` RIB/FIB, and `OperationalStateBundle`:
    - **Option 1 (SQL + JSONPath via Apache DataFusion / SQLite virtual tables):** Zero learning curve for operators; joins `devices`, `interfaces`, `bgp_neighbors`, `acls`, `routes`, `management_posture`, and `vendor_extensions` tables natively with parameterized compliance assertions (`ASSERT COUNT(*) = 0`).
    - **Option 2 (Typed Functional Filter/Comprehension DSL — NQE/CEL-style):** Ergonomic hierarchical comprehensions (`foreach device in network.devices foreach iface in device.interfaces where iface.is_up && !iface.is_loopback select { ... }`) with static type checking, line-number provenance citations, and `schema_version: 1` declarative JSON scenario integration.
  - Ship a curated **Built-in Compliance Pack** (`CIS`, `DISA STIG`, `NSA Router Hardening`, `PCI-DSS 4.0 CDE`) expressed purely as declarative query files.
  - Pair with a **Schema-Grounded NL-to-Query & Assertion Co-Pilot** in Studio UI and MCP: translates natural-language operator questions into statically validated `NQE-Lite` queries or `NetworkAssertion` JSON, previews matched node counts and concrete witnesses (catching empty-scope regex typos immediately), and never relies on an LLM to compute the verification verdict.

---

### Gap 7 — CVE / Vulnerability Exposure Correlation, Zone Posture Matrices & Compromised-Host Blast Radius

- **Why it matters:** Traditional vulnerability scanners dump thousands of unprioritized CVEs based solely on OS version strings (`IOS-XE 17.9.3`), ignoring whether the vulnerable feature (`ip http active`, `snmp-server`, `bgp`, `ikev2`, `ospf`) is actually enabled in config **and** whether the vulnerable listening port/control-plane is reachable from untrusted networks.
- **Proposed `hier_config` design (`hier_config_questions::exposure`):**
  1. **Config-Feature + Reachability CVE Triager (`VulnerabilityExposureQuestion`):**
     - Ingest offline OSV / NIST NVD / Cisco PSIRT / Juniper / Arista / Fortinet / Palo Alto JSON advisory feeds.
     - Three-stage filter for every `(device, CVE)`:
       1. *Version match* (from `OperationalStateBundle::inventory` or config header version comments like `! version 17.9.3`).
       2. *Feature-active guard* evaluated against `NeutralConfig` + `ManagementConfig` (e.g., `CVE-2023-20198` requires `ManagementApiKind::Http | Https` enabled; if disabled, downgrade from `Critical` to `NotApplicableConfigDisabled`).
       3. *Symbolic ROBDD Exposure Proof*: run reverse reachability from `Untrusted` / `Internet` / `Partner` / `Campus-Guest` zones to the vulnerable service `(device, vrf, port, acl/CoPP)`. Classify as **`ExploitableExternally`**, **`ExploitableInternallyOnly`**, **`MitigatedByAclOrCopp`**, or **`FeatureDisabled`**—and optionally synthesize a minimal `WorkflowRemediation` CLI fix (disable feature or tighten ACL/CoPP)!
  2. **Automated Zone-to-Zone Security Posture Matrix (`SecurityPostureMatrixQuestion`):**
     - Partition interfaces/subnets/VNIs/VPCs into logical **Security Zones** (`Internet`, `DMZ`, `Corp`, `PCI-CDE`, `OT/ICS`, `Mgmt`) via declarative specifiers.
     - Use single-pass `FactoredReachabilityEngine` (`DEC × Policy-AP`) to compute an exact $Z \times Z$ matrix showing `PermittedServices` (compact port/proto summary), `Blocked`, or `ViolatesPolicyMatrix`, with single-click witness packet + hop-by-hop trace for any red cell.
  3. **Compromised-Host Multi-Hop Blast Radius (`BlastRadiusQuestion`):**
     - Given an initial foothold (`ip`, `subnet`, `pod`, or `device`), compute exact 1-hop reachable `(asset, proto, port)` targets and $k$-hop lateral-movement pivot chains across jump hosts/management ports (`22`, `3389`, `5985`, `443`, `6443`).

---

### Gap 8 — Additional Enterprise Vendors, L7/Proxy Semantics & Cloud Providers (`OCI` / `IBM`)

- **Why it matters:** Large enterprises often have edge/ADC/proxy appliances and secondary clouds along critical application paths that otherwise appear as L3 black boxes:
  - **Missing Device Vendors:** **Citrix ADC / NetScaler** (`ns.conf` CS/LB vservers, responder/rewrite policies), **Cisco FTD / Firepower** (`FMC` JSON policy bundles), **Dell SmartFabric OS10**, **Extreme EXOS / VOSS**, **Pica8 PicOS**, and **Riverbed SteelHead**.
  - **Explicit Web Proxies / SASE / L7 App-ID:** Explicit HTTP `CONNECT` proxy hops (Squid, Blue Coat / Symantec ProxySG, Zscaler) where source/destination IPs terminate and re-originate at Layer 7, plus richer PAN-OS `App-ID` / FortiOS `application-list` symbolic service tags (distinguishing `ssl` vs. `web-browsing` vs. `ssh` on non-standard ports).
  - **Secondary Public Clouds:** **Oracle Cloud Infrastructure (`OCI`)** (`VCN`, `SecurityList`, `NetworkSecurityGroup`, `DRG` Dynamic Routing Gateway) and **IBM Cloud VPC** alongside existing AWS, Azure, and GCP support in `crates/hier_config_cloud`.

---

## 3. Empirical Artifact Sufficiency & Readiness Assessment

Before scheduling engineering work on any of the eight gaps above, we audited all **`1,161` existing configuration, scenario, and corpus files** currently available in the workspace (`488` in `testdata/`, `63` in `tests/`, `34` in `examples/`, and `576` in `.cache/`), alongside our shipped Rust engine crates:

| Capability Area | Existing Repo Corpus Count | Existing Engine Primitives We Can Reuse | Do We Have Sufficient Artifacts Today? | Verdict & What Else Is Needed |
| :--- | ---: | :--- | :--- | :--- |
| **1. Rich IP / MPLS / BGP Multicast** | Dedicated MC/DC scenarios (`multicast_audit_complete_protocols_mcdc`, `boost4_multicast_*`) + `62` BGP VPN/EVPN files | `dataplane::multicast`, `mpls/{lfib,ldp,cspf,sr_mpls,ti_lfa}`, `vpn_route.rs`, `evpn.rs` | **Shipped** | **Complete.** Full `PIM`, `IGMP`/`MLD`, `MSDP`, `NG-MVPN` Types 1–7, `mLDP` + `MoFRR`, `RSVP-TE P2MP`, `SR Tree-SID`, `BIER`, and `EVPN SMET`/`OISM` with interface ACL enforcement are shipped and scenario-tested. |
| **6. Declarative `NQE-Lite` Query Engine** | `488` `testdata/` scenarios & configs across 20+ dialects | `NeutralConfig`, `ManagementConfig`, `VendorExtension`, `Dataplane`, `AnswerTable`, `specifiers.rs` | **Yes — 100% Sufficient Today** | **High Confidence (95%).** Purely queries our existing in-memory IR, topology, and FIB structures. Zero external vendor artifacts required; our existing 80+ native scenarios provide an immediate golden corpus. |
| **7. CVE Exposure, Zone Matrix & Blast Radius** | `488` `testdata/` files + public OSV/NVD/PSIRT JSON schemas | `BddArena`, `FactoredReachabilityEngine`, `ManagementConfig`, `WorkflowRemediation` | **Yes — 100% Sufficient Today** | **High Confidence (92%).** Vulnerability feeds (NIST NVD 2.0, OSV, Cisco OpenVuln JSON) are open public standards; zone matrices and blast-radius graphs build directly on our shipped `DEC × Policy-AP` symbolic engine. |
| **4. Kubernetes + `Calico` / `Cilium` CNI** | `0` K8s/CNI files (`12+` Linux/`nftables` scenarios) | `hier_config_cloud` (`aws`/`azure`/`gcp`), `linux_codecs.rs`, `BddArena` | **Yes — Public CRD Schemas Sufficient** | **High Confidence (88%).** Even with `0` committed K8s files today, K8s `NetworkPolicy`, Calico CRDs, and Cilium CRDs have **100% open-source upstream Go/OpenAPI schemas and conformance test suites** (Kubernetes SIG-Network `netpol` suite) we can vendor/adapt directly. |
| **8b. `OCI` & `IBM Cloud` VPCs** | `0` OCI/IBM files (`15+` AWS/Azure/GCP scenarios) | `crates/hier_config_cloud` (`aws.rs`, `azure.rs`, `gcp.rs`) | **Yes — Public Terraform/API Specs Sufficient** | **High Confidence (85%).** Public Terraform provider schemas (`oci_core_vcn`, `oci_core_drg`) and API specs are completely open and mirror AWS/GCP primitives closely. |
| **2. Live `OperationalStateBundle` & Drift** | `1` BMP module (`bmp_store.rs`) + `lab_validation` scenarios; `0` `show`-state bundles | `bmp_store.rs`, `Topology`, `Dataplane`, `UnknownsLedger` | **Mostly Sufficient — Open Schemas Available** | **Medium-High Confidence (82%).** OpenConfig YANG JSON (`openconfig-aft`, `openconfig-lldp`, `openconfig-interfaces`) and open-source **NTC-Templates** (`show` command fixtures across Cisco/Arista/Juniper) provide rich public test fixtures to build offline state parsers immediately; real lab dumps will further harden vendor edge cases. |
| **3. `Cisco ACI` (`APIC`) & `VMware NSX-T`** | `0` APIC or NSX-T export files in repo | `evpn.rs`, `firewall.rs`, `BddArena`, `FleetPolicyStore` | **Partial — Need Sanitized Lab/Export Fixtures for Corner Cases** | **Medium Confidence (75%).** Public APIC MIM (`fvTenant`/`vzBrCP`) and NSX-T Policy OpenAPI specs are enough to build an initial MVP (`80%` of constructs), **but** subtle controller semantics (`vzAny`, taboo contracts, service-graph redirect, NSX `Applied-To` + nested dynamic group tags) really benefit from 3–5 sanitized real APIC/NSX JSON exports to reach `95%+` confidence. |
| **5. Vendor `SD-WAN` Controllers (`Viptela`, `VeloCloud`, `Silver Peak`, `Prisma SASE`)** | **Prisma SD-WAN (`ION`) SCM YAML shipped** (`paloalto_ion_scm_sdwan_mcdc.json`); `0` Viptela/VeloCloud/Silver Peak controller bundles | `nfv_sdwan.rs` (SLA/tunnel path engine), `paloalto_ion_codecs.rs`, `vpn_route.rs` | **Prisma ION Shipped; Partial for Other Controllers** | **High (`95%`) for Prisma SD-WAN ION (Shipped); `85%` for IOS-XE `sdwan` CLI; `60%` for `vManage`/VeloCloud/Silver Peak without exports.** Acquire sanitized `vManage` / VeloCloud / Orchestrator export bundles or DevNet sandbox captures before committing to remaining controller codecs. |

---

## 4. Recommended Sequencing onto the Experimental Roadmap

Based on **engineering leverage**, **alignment with `hier_config`'s config-first + closed-loop remediation identity**, and **artifact sufficiency**:

1. **Wave 1 (Ready Now — High Artifact Sufficiency & High Enterprise Differentiation):**
   - **Rich IP, MPLS & BGP Multicast (`PIM`, `NG-MVPN`, `mLDP`, `RSVP-TE P2MP`, `BIER`, `EVPN SMET`)** — *(Shipped)* closes a major gap where upstream Batfish has zero dataplane support and Forward Networks excels (`docs/plans/archived/multicast-mpls-bgp-mvpn.md`).
   - **Declarative `NQE-Lite` Query Engine & Built-in STIG/CIS Compliance Packs** — unlocks arbitrary operator/auditor queries over `NeutralConfig`, `ManagementConfig`, and `Dataplane`.
   - **CVE Config-Aware Exposure Triager, Zone Posture Matrix & Compromised-Host Blast Radius** — combines `ManagementConfig` feature checks with symbolic ROBDD reachability + `WorkflowRemediation` auto-mitigation.
2. **Wave 2 (Ready via Open Upstream Schemas):**
   - **Kubernetes `NetworkPolicy` + `Calico` + `Cilium` CNI Codecs & Pod-to-Fabric Stitching** (validated against upstream K8s SIG-Network conformance suites).
   - **Offline `OperationalStateBundle` (`OpenConfig` / JSON `show` state / NTC-Templates) & `Simulated vs. Observed` Drift Engine**.
   - **`OCI` VCN/DRG Support in `hier_config_cloud` + `Citrix NetScaler` ADC Codec**.
3. **Wave 3 (Schedule Alongside Sanitized Controller/Sandbox Captures):**
   - **`Cisco ACI` (`APIC` `polUni` JSON) & `VMware NSX-T` Policy API (`Tier-0`/`Tier-1` + `DFW`) Codecs** (seed from Cisco DevNet Always-On APIC sandbox & NSX OpenAPI captures).
   - **Remaining Vendor `SD-WAN` (`Cisco Catalyst SD-WAN / Viptela vManage`, `VeloCloud`, `Silver Peak`, `Prisma SASE`) & Explicit L7 Proxy Service-Chaining Codecs**.

---

## 5. `hier_config`-Native Capabilities Across Enterprises, Service Providers & Hyperscalers

Because `hier_config` v4 uniquely combines **bidirectional vendor codecs**, **`ResidualConfig` preservation**, **`StructureGraph` reference tracking**, **`hier_config_core::future()` / `WorkflowRemediation`**, **MPLS/SRv6/Multicast/Clos simulation**, and a **336-bit dual-stack ROBDD engine**, it can deliver closed-loop capabilities tailored to the hardest operational challenges across **Enterprises**, **Service Providers**, and **Hyperscalers**:

### 5.1 Automated Dead-Config and Technical-Debt Decommissioner

Enterprise routers, switches, and firewalls routinely accumulate 15–35% dead configuration over years of migrations—unreferenced `community-list`s, `prefix-list`s, `route-map`s, `object-group`s, ACLs, NAT pools, shadowed filter lines, and administratively down orphan VLANs/SVIs—wasting hardware TCAM and slowing change reviews.

- **Synthesis + Proof Loop (`Safe Prune`):**
  1. Identify unreferenced structures via `StructureGraph::from_neutral()` across all 16 referenceable kinds (`unused_structures`) plus unreachable rules via `FilterLineReachabilityQuestion`.
  2. Prune candidate dead structures on an ephemeral `StagedNetwork` branch and render candidate vendor configs.
  3. Prove **exact behavioral equivalence**: assert `differential_reachability == ∅`, `differential_routes == ∅`, and `bgp_rib` parity across the device's Cone of Influence.
  4. Emit minimal, reviewable `WorkflowRemediation` + `rollback` scripts per device, guaranteed free of forwarding or control-plane side effects.

### 5.2 DHCP Relay and Device Management-Service Reachability Verifier

!!! success "Shipped"
    Implemented in `crates/hier_config_questions/src/service_reachability.rs` (`DhcpRelayReachabilityQuestion`, `DeviceServiceReachabilityQuestion`, `verify_device_services`, `assert_dhcp_relay_reachable`, `assert_device_services_reachable`) and exposed via `hier_config_server` (`dhcp_relay_reachability`, `device_service_reachability` / `verify_device_services` questions & assertions), MCP, and `hcfg query`.

Many production incidents stem not from user-plane routing failures, but from broken **infrastructure control services**—clients failing to obtain DHCP leases across VRF boundaries, or switches unable to reach NTP, TACACS+, RADIUS, Syslog, or DNS servers from their configured management source interface.

- **End-to-End DHCPv4/v6 Relay Verification *(Shipped)*:** Models client broadcast/multicast on access SVIs → `ip helper-address` / `ipv6 dhcp relay` `giaddr`, VRF override, and `source-interface` selection → unicast `UDP/67` (`UDP/547`) reachability across transit ACLs/firewalls to the DHCP server → server unicast return path back to the relay SVI/loopback.
- **Automated Device-Service Audit (`verify_device_services`, *Shipped*):** Extracts configured `ntp`, `tacacs+`, `radius`, `syslog`, `dns`, `snmp-trap`, and `sflow`/`ipfix` server targets alongside their explicit `(vrf, source_interface)` bindings in `ManagementConfig`, and verifies bidirectional reachability to every target server.

### 5.3 IPAM and ASN Overlap Auditor with Source-of-Truth Reconciliation

- **Address & ASN Hygiene:** Automatically surface unintentional duplicate IPv4/IPv6 addresses (distinguished cleanly from legitimate VRRP/HSRP, MLAG peer-gateway, and Anycast VIPs), overlapping RFC 1918 CIDRs across VRFs slated for route leaking, `/30` vs. `/31` point-to-point subnet mask mismatches, and private BGP ASN reuse that triggers `AS_PATH` loop drops when `allowas-in` / `as-override` is absent.
- **Bidirectional Source-of-Truth (SoT) Reconciliation:** Ingest NetBox / Nautobot / CSV inventory exports and diff them against `NeutralConfig` + `OperationalFactBundle` reality—producing structured **"In Config, Missing in SoT"** and **"In SoT, Drifted on Device"** reconciliation tables for interfaces, VRFs, VLANs, prefixes, platforms, and cabling.

### 5.4 Privacy-Safe Structural Residual and Diagnostic Agent Bundle

!!! success "Shipped"
    Implemented in `crates/hier_config_questions/src/residual_bundle.rs` (`ResidualAgentBundle`, `export_residual_agent_bundle`) and exposed via `hier_config_server` (`/api/v1/diagnostics`, REST bundle endpoint, `residual_agent_bundle` question, and `export_residual_agent_bundle` MCP tool) and `hcfg query residual-agent-bundle`.

- Clusters unmodeled `ResidualConfig` subtrees across a fleet into **anonymized AST grammar skeletons** (scrubbing all IPs, ASNs, hostnames, descriptions, and `$HC_HMAC$`/`$HC_ENC$` tokens so zero confidential customer data leaves the environment).
- Ranks templates by `(EpistemicImpact × AffectedDevices × LineCount)` and emits self-contained synthetic vendor CLI & declarative scenario reproducer skeletons for rapid codec-gap closure and the future Containerlab oracle loop (`4.6`).

### 5.5 Hardware TCAM and Optical Encap-MTU Budget Auditor

- **Hardware Table Overflow Pre-Check:** Combine device hardware profiles (e.g., Broadcom Trident/Tomahawk/Jericho, Arista `7050X3`/`7280R3`, Cisco `Nexus 9300`, Juniper `QFX5120`) with exact expanded `ACL × NetworkObjectGroup × ServiceObjectGroup` cross-product counts, converged per-VRF IPv4/IPv6 LPM route totals, ECMP group counts, and VXLAN scale limits to block changes that pass logical BDD checks but would exhaust hardware TCAM/FIB tables.
- **Optical Margin & Encap-Aware Path MTU Budget:** Audit transceiver `Rx/Tx dBm` link margins (`Rx_dBm - sensitivity_floor < 3.0 dB` brownout risk), FEC uncorrectable error rates, and end-to-end encapsulation MTU budgets (`L2 MTU` vs. `IP MTU` vs. `MPLS +4B×N` vs. `VXLAN +50B` vs. `IPsec +56..76B` vs. `SRv6 +40..88B` vs. `QinQ +4B`).

### 5.6 Partner Extranet and NAT-Overlap Collision Simulator

- Given two snapshots or VRFs with colliding RFC 1918 space (e.g., both sides using `10.0.0.0/8`), compute exact prefix collision sets, verify via symbolic ROBDD reachability that proposed Twice-NAT / NPTv6 and VRF route-map policies translate 100% of overlapping traffic with zero untranslated leakage, and synthesize minimal Twice-NAT + prefix-list configurations backed by `WorkflowRemediation`.

### 5.7 Cryptographic Posture and Certificate Lifetime Auditor

!!! success "Shipped (Wave 1.8 — 100% Complete)"
    - **Auditor & Compliance Profiles:** `CryptoPostureQuestion` (`crates/hier_config_questions/src/crypto_posture.rs`) auditing VPN/IKEv1/IKEv2/IPsec/MACsec, management plane (`SSH`/`Telnet`/`HTTP`/`SNMP`/`TLS`), routing/FHRP authentication, peer transform mismatches, and pure-Rust Base64 + ASN.1 DER X.509 PEM certificate expirations/keys/signatures; compliance mapping to `PCI-DSS-4.0`, `NIS2`, `FIPS-140-3`, and `CNSA-2.0-PQC`; `crypto_posture_clean` assertion; per-finding remediation hints; and `hier_config_server` / MCP / `hcfg query crypto-posture` dispatch.
    - **Peer-Coordinated Remediation & Rollback Synthesis:** `CryptoPostureQuestion::execute_result()` / `synthesize_crypto_remediation_plan()` (`CryptoPostureResult`, `CryptoRemediationPlan`, `CryptoUpgradePlan`) grouping findings into hitless multi-stage peer-coordinated transitions (`Stage 1: add strong proposal/key-chain alongside legacy on both peers` → `Stage 2: cutover` → `Stage 3: remove weak legacy`) and single-device management/PKI hardening plans with reverse-ordered per-device rollback scripts across `Cisco IOS/IOS-XE`, `Cisco NX-OS`, `Arista EOS`, `Juniper Junos`, `Cisco IOS-XR`, `FortiOS`, `PAN-OS`, and structured generic fallback—exposed via `crypto_remediation_plan` and `crypto_posture` (`include_remediation=true`) across REST, MCP, and `hcfg query`.

### 5.8 Syslog, PCAP and Flow-Drop Incident Root-Cause Correlator

- **Symptom-to-Root-Cause Inversion (`Explain Incident`):** During live incidents, operators start with an observed failure artifact—a pasted firewall deny syslog line (`%ASA-4-106023`, PAN-OS `TRAFFIC deny`, FortiOS `iprope_in_check`, Junos `RT_FLOW_SESSION_DENY`), a `tcpdump`/PCAP packet header, an `ICMP Destination Unreachable` / `Packet Too Big` / `Time Exceeded` quote, or an IPFIX drop record—not a clean pre-NAT origin 5-tuple.
- **Bidirectional Preimage Reconstruction:** Parse the raw log/packet artifact, automatically locate the exact `(vantage_node, vrf, ingress_iface, pre_or_post_nat_stage)` in `NetworkSnapshot`, apply `symbolic_preimage_ipv4` / `symbolic_lb_pullback` upstream to recover all candidate origin sources and forward `TracerouteEngine` downstream to trace packet fate, and return the exact root-cause `(device, file, line_range, stanza)` alongside a minimal verified remediation preview.

### 5.9 Quantitative Change-Envelope Budgets for Safe Self-Service

- **Machine-Enforced Blast-Radius Envelopes (`ChangeEnvelopePolicy`):** Not every change belongs in a 1-hour CAB meeting, yet autonomous NetDevOps agents and self-service portals need hard guardrails. Allow teams to bind declarative quantitative budgets to change classes—for example, `port_vlan_provisioning`: `max_affected_devices <= 2`, `max_affected_vrfs <= 1`, `forbidden_zones_touched = ["PCI_CDE", "OT_SCADA"]`, `zero_bgp_session_drops = true`, `min_surviving_cut >= 2`, and `verdict == Proven`.
- **Sub-50ms Auto-Approve vs. Escalate Verdict:** Evaluate the candidate branch against both `NetworkAuditSuite` and `ChangeEnvelopePolicy` in `< 50 ms` via `hcfg audit --envelope`, REST, or MCP—emitting a signed **Auto-Approve** receipt when strictly inside the envelope or an explicit **Escalate-to-CAB** diff detailing which boundary was exceeded.

### 5.10 Day-0 and Day-1 Cutover Pre-Flight Readiness Verifier

- **Physical & Control-Plane Plug-In Safety (`verify_cutover_readiness`):** Before racking a greenfield switch/router or swapping a brownfield appliance, validate the staged Day-0/Day-1 configuration against the target site snapshot and expected physical port map (`LLDP` cabling contract, transceiver media/speed/breakout compatibility, and PoE budget).
- **Zero-Disruption Insertion Proof:** Prove before a single cable is plugged in that:
  1. Out-of-band / ZTP / Bastion management (`SSH`, `HTTPS`, `gNMI`, `TACACS+`, `NTP`) is bidirectionally reachable in the management VRF.
  2. Inserting the device **cannot** usurp the active **STP Root Bridge**, overwrite VLANs via **VTP**, trigger **MLAG/vPC split-brain**, preempt active **HSRP/VRRP** gateways prematurely, or leak bogon/summary routes before traffic-drain preconditions complete.

### 5.11 ECMP Hash-Polarization and RoCEv2 Lossless QoS Verifier

- **ECMP / LAG Entropy & Polarization Modeling:** Model per-device load-balancing hash inputs and seeds (`src_ip`, `dst_ip`, `L4 ports`, IPv6 `flow-label`, MPLS `ELI/EL` entropy labels, `GTP TEID`, symmetric vs. asymmetric seed) plus BGP `dmzlink-bw` UCMP weights—detecting **multi-tier ECMP hash polarization** (where spine and leaf hash on identical fields/seeds, leaving 50–75% of spine uplinks idle) and **tunnel flow-pinning** (GRE/IPsec/static-VXLAN outer headers collapsing thousands of inner flows onto a single LAG member).
- **End-to-End DSCP-Bleaching & AI/ML RoCEv2 Lossless Fabric Audit:** Trace QoS markings and lossless Ethernet flow control hop-by-hop across multi-vendor paths—catching untrusted switchports or WAN handoffs that silently **bleach `DSCP -> 0`**, tunnel `uniform` vs. `pipe` outer-header DSCP mismatches, and broken **Priority Flow Control (`PFC`) / `ECN` / buffer-headroom** continuity across **AI/ML GPU RoCEv2** leaf-spine fabrics.

### 5.12 Split-Horizon DNS and Anycast GSLB Failover Modeling

- **Name-to-VIP Resolution & Health Fate-Sharing:** Application outages often originate in **DNS / GSLB traffic steering** (`F5 BIG-IP DNS / GTM`, `AWS Route 53`, `Cloudflare`, `Infoblox` internal vs. external split-horizon views) rather than IP routing alone. Lower DNS zones, CNAME chains, geo/weighted GSLB wide-IP pools, and health-monitor dependencies into the snapshot so `trace` and `reachability` accept `dst_fqdn="api.corp.example"` directly—automatically flipping GSLB answers to secondary/DR VIPs when an underlying `Dataplane` failure breaks primary pool health checks.
- **Anycast VIP BGP Catchment Shift Analysis:** For Anycast services (DNS resolvers, CDN edges, DDoS scrubbers, Anycast RP/gateways), partition source cohorts by winning BGP exit/site under steady state and all single-link/peer failures, flagging unexpected cross-continent tromboning or regional blackholes when a local instance withdraws its `/32` or `/128` VIP.

### 5.13 Regulatory Scope-Contagion and Purdue Conduit Evidence Engine

*(Full specification: [PCI DSS v4.0.1 & Purdue / `IEC 62443` Segmentation](../verification/pci-and-purdue-segmentation.md))*

- **Automated 3-Tier PCI DSS v4.0.1 Scope Graph & Scope-Reduction Optimizer:** Computes exact **`CDE`**, **`Connected-to` / `Security-Impacting`** (minimal enforcement cut-set NSCs + their `ManagementConfig` `AAA`/`NTP`/`Syslog`/`DNS` servers + 2-hop stepping-stone pivots), and **`Out-of-Scope`** boundaries from `CDE` seeds; proves continuous dual-stack IPv4/IPv6 + $N-1$-failover **`Req 11.4.5` / `11.4.6`** isolation on every NSC PR; catches **stateless `TCP established` ACLs masquerading as stateful controls** (`Req 1.4.2`, `VAR_TCP_FLAGS` vs. `VAR_TRACKED`), outbound CDE leaks (`1.3.2`), and direct untrusted-to-CHD DNAT (`1.4.4`); enforces `Req 1.2.5 / 1.2.7` rule-justification & `approved_until` TTL ledgers; certifies 1,000+ store `P2PE` symmetry cohorts; and synthesizes minimal `WorkflowRemediation` changes to shrink audit scope.
- **7-Tier Purdue (`ISA-95` / `IEC 62443`) Conduits, Cell Isolation & Industrial Fieldbus/Rings:** Enforces no level-skipping bypasses (`L4/L5 -X-> L0..L3`), **mandatory `L3.5 IDMZ` session termination (`no routed transit`)**, **horizontal intra-level `cell_id` isolation** (`Cell_A -X-> Cell_B` stopping flat-VLAN plant ransomware), **`SIS` (`SL-T 4`) write-lock**, `L2.5` IIoT unidirectional/outbound-only proxy rules, and **`DualHomedBypassQuestion`** (catching multi-NIC EWS/rogue modems in `ARP`/`MAC` facts)—extending in Wave 4 to L2 `PROFINET`/`GOOSE` EtherTypes, `Modbus`/`CIP`/`S7` function-code DPI, `MRP`/`REP`/`DLR`/`PRP` industrial rings, and `SL-T` vs. `SL-A` conduit grading.
- **7th `VisualGraph` Swimlane Lens & QSA / Auditor Evidence Packages:** Renders Purdue `L5..L0` swimlanes + `PCI CDE` vaults with clickable scope-contagion edges in Studio UI, and exports deterministic, snapshot-signed QSA / NERC-CIP evidence bundles with quarterly attestation diffs.

### 5.14 Branch Metered-Backup Guard, Wireless Anchors and A-B Feed Disjointness

- **Metered LTE / 5G / Satellite Last-Resort Circuit Guard (Retail & Branch Fleets):** Store, clinic, and branch routers frequently rely on metered cellular or satellite links (`backup interface`, IP SLA tracked routes, SD-WAN `last-resort` overlays). Prove mathematically that:
  1. In steady state, **zero** flows traverse metered interfaces (preventing silent \$100k+ cellular overage bills from routing MED/local-pref drift).
  2. Under primary WAN failure, **only** allowlisted business-critical classes (`POS` payment traffic, `VoIP`, `OOB Mgmt`) traverse the backup link while bulk OS updates, guest Wi-Fi, and CCTV streams are blocked or shaped.
- **Campus & Store Wireless Anchor Stitching (`CAPWAP` / `PAPI` / Mobility Tunnels):** Model centralized vs. local-breakout WLAN controller tunnels (`UDP/5246,5247` `CAPWAP`, Aruba `GRE`, Mobility Anchor DMZ handoffs, and outer-tunnel MTU ceilings) so client-to-application traces include wireless encapsulation and controller failover rather than stopping at the access switchport.
- **Financial & Broadcast A/B Multicast Feed Disjointness (`assert_disjoint_trees`):** On low-latency trading (`CME`/`NASDAQ`/`OPRA`), media broadcast (`SMPTE ST 2110`), and industrial telemetry fabrics, prove that redundant multicast trees `(S_A, G_A)` and `(S_B, G_B)` share **zero physical links, switches, linecards, or SRLGs**, while auditing IGMP/PIM subscriber entitlement ACLs per tenant port.

### 5.15 Service Provider Peering Security, RPKI ROV and RTBH FlowSpec Guardrails

- **MANRS, `RPKI ROV` & `IRR` / `PeeringDB` Policy Drift Auditor:** For ISPs, IXPs, MSOs, and enterprise multi-homed ASNs, ingest offline **RPKI Validated ROA Payloads (`VRP` JSON)**, **IRR `AS-SET` expansions** (`bgpq4`/RADB JSON), and **PeeringDB** `infoPrefixes4/6` records—proving inbound customer `prefix-list`s, `as-path` filters, `RFC 9234` `OTC` roles, and `maximum-prefix` limits match registered customer cones and never leak transit routes between upstream peers (valley-free peering).
- **`RTBH` (`RFC 5635`) & `BGP FlowSpec` (`RFC 8955`/`8956`) Blast-Radius Guardrails:** Service providers allow customers and DDoS scrubbers to signal blackhole communities (`ASN:666`) or FlowSpec traffic-filtering rules. Verify via symbolic route-policy analysis (`minesweeper` + `BddArena`) that no customer session can blackhole or redirect a prefix wider than `/32` IPv4 (`/128` IPv6) or outside that customer's authorized CIDR blocks.

### 5.16 Multi-Tenant VPN Route-Target Isolation, Flex-Algo, PTP Timing and CGNAT

- **Cross-Tenant `Route-Target` (`RT`) Contagion & Inter-AS Option A/B/C Verifier:** Across hundreds of carrier `L3VPN` / `EVPN` PEs, build the global bipartite `(Tenant VRF <-> Route-Target)` import/export graph to catch fat-fingered `RT` collisions (`65000:1042` vs. `65000:1402`) that silently bridge two customers' private networks (distinguished from declared Hub-and-Spoke / Extranet services), while validating **Inter-AS MPLS Option A/B/C (`RFC 8277` BGP-LU)** label continuity and **`EVPN-VPWS` / `L2VPN` pseudowire** MTU/control-word symmetry.
- **`SR Flex-Algo` (`RFC 9350`) Plane Disjointness, Micro-Loop Avoidance & 5G `PTP`/`SyncE` Timing Chains:** Prove low-latency vs. diverse `Flex-Algo` planes stay SRLG-disjoint across failures, audit IGP `microloop-avoidance` consistency during SPF convergence, and model **`IEEE 1588v2 PTP` (`G.8275.1`/`G.8275.2`) & `SyncE`** clock-distribution topologies (`PRTC` -> `T-BC` -> `T-TSC` `gNodeB`) for timing loops, non-PTP-aware transit switches, and max-hop phase-budget violations.
- **Carrier-Grade NAT (`CGNAT` PBA / `MAP-T` / `DS-Lite`) Exhaustion & Hairpin Auditor:** Validate `RFC 6598` (`100.64.0.0/10`) deterministic Port-Block Allocation (`PBA`) pool sizing (`subscriber_count * ports_per_block <= public_ips * usable_ports`), endpoint-independent mapping consistency, and intra-CGNAT hairpinning.

### 5.17 Hyperscaler Clos Valley-Free Invariants, GPU Rail-Alignment and DPU Offload

- **`RCDC`-Style Clos Valley-Free Monotonicity & `SONiC` `TSA`/`TSB` Drain Proofs:** Automatically infer Clos tier roles (`T0` ToR, `T1` Leaf, `T2` Spine, `T3` Super-Spine via topology structure or `RFC 9234` BGP roles) and prove across steady state **and all $k$-link failure states** that zero flows violate **`up-then-down` valley-free monotonicity** (catching policy bugs that turn a `T0` ToR or `T1` Leaf into a transit router between two Spines during link cuts), alongside native `SONiC` `TSA`/`TSB` (`BGP_MON` / `bgp suppress-fib-pending`) maintenance drain verification.
- **AI/ML GPU Backend Rail-Alignment & `PFC` Cyclic-Buffer-Dependency (`CBD`) Deadlock Proof:** For 400G/800G GPU training clusters (`RoCEv2` / Ultra Ethernet), verify via `LLDP` + subnet/ASN rules that every GPU server's `rail-k` NIC connects strictly to `Rail-k` leaf planes (preventing cross-rail cabling that degrades `AllReduce` collective throughput by 30–50%), construct the global lossless queue-to-queue dependency graph across primary and `TI-LFA`/ECMP failover paths, and mathematically prove **zero Cyclic Buffer Dependencies (`CBD == ∅`)** so `PFC` XOFF backpressure can never deadlock the fabric.
- **Bare-Metal DPU / SmartNIC Host-Edge Offload (`SONiC DASH`, `OVN`, `Pensando`):** Lower host DPU/SmartNIC VPC overlay tables (`VXLAN`/`GENEVE` mappings, stateful ENI security groups, Hairpin/VIP policies) into `NetworkSnapshot` ahead of the physical `T0` ToR port so bare-metal cloud and multi-tenant GPU cluster traces model the true security and encapsulation boundary on the server NIC.
