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
| **Query Extensibility** | General-purpose, typed functional query language (**NQE**) over the normalized network schema with 1,000+ compliance/posture checks. | Fixed catalog of ~75 compiled Rust/PyO3 `Question` structs plus SQL-on-Arrow roadmap. | Add **NQE-Lite Declarative Query & Rule DSL** (CEL / typed Datalog / SQL-over-IR) for zero-compile custom compliance and inventory queries. |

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
  - **Palo Alto Prisma SD-WAN & Prisma Access / Zscaler SASE:** Service-connection IPsec tunnels, security processing nodes, and cloud-SWG/ZTNA policy enforcement hops.
- **Proposed `hier_config` design:** Build vendor-specific controller JSON/CLI frontend codecs (`viptela_codecs.rs`, `velocloud_codecs.rs`, `prisma_sase_codecs.rs`) that lower OMP TLOCs, centralized topology filters, and DIA/SASE service-chaining policies directly into an enriched `NfvSdwanConfig` IR + BGP/OMP control-plane solver.

---

### Gap 6 — Declarative Network Query Engine (`NQE-Lite`) Over `NeutralConfig` & `Dataplane`

- **Why it matters:** Forward Networks' **NQE** turns the normalized network twin into an open programmable database: security and platform teams write concise, strongly typed declarative queries (e.g., *"List all internet-facing interfaces without an inbound ACL or uRPF"*, *"Verify every BGP peer in AS 65001 uses TCP-AO/MD5 and max-prefix <= 5000"*, *"Check DISA STIG / CIS benchmark controls across 14 vendors"*) without modifying engine source code or recompiling binaries.
- **Proposed `hier_config` design (`hier_config_questions::nqe`):**
  - Embed a fast, sandboxed, deterministic query evaluator over `NeutralConfig`, `ManagementConfig`, `VendorExtension`, `Topology`, `Dataplane` RIB/FIB, and `OperationalStateBundle`:
    - **Option 1 (SQL + JSONPath via Apache DataFusion / SQLite virtual tables):** Zero learning curve for operators; joins `devices`, `interfaces`, `bgp_neighbors`, `acls`, `routes`, `management_posture`, and `vendor_extensions` tables natively with parameterized compliance assertions (`ASSERT COUNT(*) = 0`).
    - **Option 2 (Typed Functional Filter/Comprehension DSL — NQE/CEL-style):** Ergonomic hierarchical comprehensions (`foreach device in network.devices foreach iface in device.interfaces where iface.is_up && !iface.is_loopback select { ... }`) with static type checking, line-number provenance citations, and `schema_version: 1` declarative JSON scenario integration.
  - Ship a curated **Built-in Compliance Pack** (`CIS`, `DISA STIG`, `NSA Router Hardening`, `PCI-DSS 4.0 CDE`) expressed purely as declarative query files.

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
| **1. Rich IP / MPLS / BGP Multicast** | `9` incidental mentions (`0` dedicated PIM/MVPN topologies); `62` BGP VPN/EVPN files; `5` MPLS SR/LDP/RSVP scenarios | `mpls/{lfib,ldp,cspf,sr_mpls,ti_lfa}`, `vpn_route.rs` (`RD`/`RT` 8-byte wire types), `evpn.rs` (`Type-3 IMET`), `RouteArena` | **Yes — Ready to Implement Now** *(via RFC + public CLI specs + Containerlab)* | **High Confidence (90%).** All protocols (`RFC 4601`, `3376`, `6513/6514`, `6388`, `4875`, `8279`, `9251`) and vendor CLIs (`IOS/XR/NX-OS`, `EOS`, `Junos`, `SR-OS`, `FRR`) are exhaustively documented in open IETF RFCs and public vendor guides, and freely testable in Containerlab (`FRR pimd`, `cEOS`, `SR Linux`) without proprietary controller exports. Curate synthetic golden MC/DC scenarios during Phase 1–5. |
| **6. Declarative `NQE-Lite` Query Engine** | `488` `testdata/` scenarios & configs across 20+ dialects | `NeutralConfig`, `ManagementConfig`, `VendorExtension`, `Dataplane`, `AnswerTable`, `specifiers.rs` | **Yes — 100% Sufficient Today** | **High Confidence (95%).** Purely queries our existing in-memory IR, topology, and FIB structures. Zero external vendor artifacts required; our existing 80+ native scenarios provide an immediate golden corpus. |
| **7. CVE Exposure, Zone Matrix & Blast Radius** | `488` `testdata/` files + public OSV/NVD/PSIRT JSON schemas | `BddArena`, `FactoredReachabilityEngine`, `ManagementConfig`, `WorkflowRemediation` | **Yes — 100% Sufficient Today** | **High Confidence (92%).** Vulnerability feeds (NIST NVD 2.0, OSV, Cisco OpenVuln JSON) are open public standards; zone matrices and blast-radius graphs build directly on our shipped `DEC × Policy-AP` symbolic engine. |
| **4. Kubernetes + `Calico` / `Cilium` CNI** | `0` K8s/CNI files (`12+` Linux/`nftables` scenarios) | `hier_config_cloud` (`aws`/`azure`/`gcp`), `linux_codecs.rs`, `BddArena` | **Yes — Public CRD Schemas Sufficient** | **High Confidence (88%).** Even with `0` committed K8s files today, K8s `NetworkPolicy`, Calico CRDs, and Cilium CRDs have **100% open-source upstream Go/OpenAPI schemas and conformance test suites** (Kubernetes SIG-Network `netpol` suite) we can vendor/adapt directly. |
| **8b. `OCI` & `IBM Cloud` VPCs** | `0` OCI/IBM files (`15+` AWS/Azure/GCP scenarios) | `crates/hier_config_cloud` (`aws.rs`, `azure.rs`, `gcp.rs`) | **Yes — Public Terraform/API Specs Sufficient** | **High Confidence (85%).** Public Terraform provider schemas (`oci_core_vcn`, `oci_core_drg`) and API specs are completely open and mirror AWS/GCP primitives closely. |
| **2. Live `OperationalStateBundle` & Drift** | `1` BMP module (`bmp_store.rs`) + `lab_validation` scenarios; `0` `show`-state bundles | `bmp_store.rs`, `Topology`, `Dataplane`, `UnknownsLedger` | **Mostly Sufficient — Open Schemas Available** | **Medium-High Confidence (82%).** OpenConfig YANG JSON (`openconfig-aft`, `openconfig-lldp`, `openconfig-interfaces`) and open-source **NTC-Templates** (`show` command fixtures across Cisco/Arista/Juniper) provide rich public test fixtures to build offline state parsers immediately; real lab dumps will further harden vendor edge cases. |
| **3. `Cisco ACI` (`APIC`) & `VMware NSX-T`** | `0` APIC or NSX-T export files in repo | `evpn.rs`, `firewall.rs`, `BddArena`, `FleetPolicyStore` | **Partial — Need Sanitized Lab/Export Fixtures for Corner Cases** | **Medium Confidence (75%).** Public APIC MIM (`fvTenant`/`vzBrCP`) and NSX-T Policy OpenAPI specs are enough to build an initial MVP (`80%` of constructs), **but** subtle controller semantics (`vzAny`, taboo contracts, service-graph redirect, NSX `Applied-To` + nested dynamic group tags) really benefit from 3–5 sanitized real APIC/NSX JSON exports to reach `95%+` confidence. |
| **5. Vendor `SD-WAN` Controllers (`Viptela`, `VeloCloud`, `Silver Peak`, `Prisma`)** | `0` controller export bundles (`2` generic `nfv_sdwan` scenarios) | `nfv_sdwan.rs` (SLA/tunnel path engine), `vpn_route.rs` | **Insufficient Artifacts Today for Full Controller Fidelity** | **Low-Medium Confidence (60% without exports; 85% for IOS-XE `sdwan` CLI).** IOS-XE autonomous/cEdge CLI (`sdwan` / `omp`) is publicly documented, **but** centralized `vManage` JSON policy templates, VeloCloud enterprise portal JSONs, and Silver Peak `Orchestrator` schemas are proprietary and sparsely documented publicly—acquire sanitized controller export bundles or DevNet sandbox captures before committing to full controller codecs. |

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
   - **Vendor `SD-WAN` (`Cisco Catalyst SD-WAN / Viptela vManage`, `VeloCloud`, `Prisma SASE`) & Explicit L7 Proxy Service-Chaining Codecs**.
