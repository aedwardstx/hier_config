# PCI DSS v4.0.1 & Purdue / `IEC 62443` Segmentation Assurance

> **Status:** Stage 1 (`2.11`) shipped as an experimental feature; Stage 2 (`4.5`) remains roadmap. Requirement-level coverage, confidence, and open gaps: [PCI & Purdue Traceability Register](pci-purdue-traceability.md).  
> **Target Crates:** `hier_config_ir`, `hier_config_codecs`, `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions`, `hier_config_viz`, `hier_config_server`, `hier_config_ui`, `hier_config_cli` (`crates/hier_config_core` untouched).

Payment-card compliance (**PCI DSS v4.0.1**) and industrial operational-technology segmentation (**Purdue Enterprise Reference Architecture `ISA-95` / `IEC 62443`**) are often treated as unrelated domains. In real infrastructure—retail chains running point-of-sale (`POS`) lanes alongside store refrigeration/HVAC `BACnet`/`Modbus` controllers, automated cold-chain warehouses, hospital campuses, and energy utilities—**both frameworks coexist on the same physical switching, VRF, SD-WAN, and firewall estate**, and both fail through the exact same structural blind spots: transitive lateral-movement pivots, unintended Layer-2/VRF bridges, dual-stack IPv6 shadow paths, dual-homed hosts, and stale temporary firewall exceptions.

This document specifies how `hier_config` models, proves, visualizes, and remediates **PCI DSS v4.0.1** and **Purdue / `IEC 62443`** segmentation from a single declarative **Zone & Conduit Policy** over `NetworkSnapshot` and the 336-bit symbolic ROBDD engine.

---

## 1. Unified Declarative Zone & Conduit Model (`zones.yaml`)

Rather than hard-coding IP subnets inside dozens of ad-hoc scripts, operators bind topological selectors (devices, VRFs, VLANs, SVIs, VXLAN VNIs, cloud VPCs/tags, or `OperationalFactBundle` endpoint groups) to typed **Zones** and explicit **Conduits**:

```yaml
schema_version: 1
frameworks: [pci_dss_4_0_1, iec_62443_3_3]

zones:
  - id: pci_cde_pos
    kind: pci_cde
    selectors: ["vrf=VRF_CDE", "vlan=410", "tag=cde-cardholder"]

  - id: ot_line1_cell
    kind: purdue
    purdue_level: L1_basic_control     # L0_process | L1_basic_control | L2_area_hmi | SIS_safety | L2_5_iiot | L3_site_ops | L3_5_idmz | L4_enterprise_it | L5_untrusted
    cell_id: packaging_line_1          # Enforces horizontal Cell_1 -X-> Cell_2 isolation
    iec_security_level_target: SL3     # SL1..SL4

  - id: ot_sis_esd
    kind: purdue
    purdue_level: SIS_safety
    cell_id: packaging_line_1
    iec_security_level_target: SL4

  - id: plant_idmz
    kind: purdue
    purdue_level: L3_5_idmz
    iec_security_level_target: SL3
    must_terminate_sessions: true      # Zero routed L4 <-> L3 packet transit permitted

  - id: store_hvac_bms
    kind: purdue
    purdue_level: L2_area_hmi
    cell_id: store_bms
    iec_security_level_target: SL2

  - id: corp_it
    kind: enterprise_it
    purdue_level: L4_enterprise_it

conduits:
  - id: pos_to_acquirer_tls
    from_zone: pci_cde_pos
    to_zone: payment_dmz_proxy
    allowed_services: ["tcp/443", "tcp/8443"]
    require_stateful_inspection: true
    require_encryption: tls_1_2_plus
    justification: "POS tokenization & authorization proxy"
    owner: "payments-neteng"
    review_interval_days: 180

  - id: idmz_pi_replica_pull
    from_zone: plant_idmz
    to_zone: ot_site_historian_l3
    allowed_services: ["tcp/5450"]
    require_stateful_inspection: true
    justification: "OSIsoft PI-to-PI unidirectional historian replication"
    owner: "ot-platform"
```

---

## 2. PCI DSS v4.0.1 Deep-Dive Capabilities

### 2.1 Automated Three-Tier PCI Scope Classifier & Scope-Reduction Optimizer

PCI SSC scoping guidance partitions every network component into **three** categories—not two:

```mermaid
flowchart LR
    OOS["Out-of-Scope (OOS)\nGuest Wi-Fi, Store HVAC/CCTV,\nGeneral Corp Subnets"] -. "Blocked (proven == empty)\nor MFA Protocol-Break Bastion" .-> CT
    CT["In-Scope: Connected-To &\nSecurity-Impacting Systems\n(NSCs, Bastions, AD/AAA, NTP,\nSyslog/SIEM, Shared Jump Hosts)"] -->|"Strictly Enumerated\nStateful Conduits"| CDE["In-Scope: CDE\n(POS, Payment Switch, HSM,\nPAN Storage / Processing)"]
    OOS -- "ACCIDENTAL LEAK!\n(VRF RT typo / IPv6 RA / L2 trunk)\n=> Scope Contagion!" --> CDE
```

Starting solely from declared **`CDE`** seeds, `PciScopeGraphQuestion` computes the exact formal scope boundary across five contagion vectors:

1. **Layer-2 Broadcast-Domain Contagion (`Layer2Topology`):** Any VLAN, un-isolated PVLAN port, native-VLAN mismatch, IRB bridge, or EVPN L2VNI sharing Layer-2 adjacency with a `CDE` interface without an inline stateful firewall automatically elevates all attached subnets/hosts to **`CDE (Shared L2 Domain)`**.
2. **Direct L3/Overlay Reachability Contagion (336-Bit Dual-Stack ROBDD):** Runs symbolic forward (`* -> CDE`) and reverse (`CDE -> *`) reachability across both **IPv4 (`ip_version = 0`) and IPv6 (`ip_version = 1`)**. Any non-`CDE` prefix with permitted packets outside declared `conduits` is flagged as **`ScopeContagionDirect`** with concrete witness 5-tuples.
3. **Two-Hop "Stepping-Stone" Pivot Contagion:** Identifies shared infrastructure (`Active Directory`, backup media servers, CI/CD runners, monitoring pollers) reachable from `Out-of-Scope` (`Corp`) that *also* hold permitted conduits into `CDE` without a designated MFA jump-host / protocol-break boundary—exposing hidden lateral-movement paths (such as the classic *HVAC Vendor → Corp → Store POS* breach chain).
4. **Automatic `Security-Impacting` NSC Discovery:** Computes the minimal enforcement cut-set (`PolicyPathQuestion`) of routers, switches, firewalls, load balancers, and cloud security groups whose policy removal would increase reachability into `CDE`, **plus** every `AAA` (`TACACS+`/`RADIUS`), `NTP`, `Syslog`/`SIEM`, and `DNS` server referenced by `ManagementConfig` on those NSCs.
5. **Scope-Reduction Remediation Synthesizer:** Ranks candidate containment points by `(devices_removed_from_scope / rule_churn)`, verifies zero breakage against utilized flows, and renders minimal `WorkflowRemediation` CLI to shrink audit scope before QSA assessment.

### 2.2 Continuous Dual-Stack & $N-1$-Failure Segmentation Proof (`Req 11.4.5` & `11.4.6`)

Manual `nmap` segmentation testing (required annually for merchants under **Req 11.4.5**, **every 6 months** for service providers under **Req 11.4.6**, and **after any change to segmentation controls**) samples only a handful of vantage VLANs under steady-state routing. `hier_config` proves mathematically:

- **100% Vantage & Protocol Completeness:** Evaluates `reachability(src = All(OutOfScope), dst = All(CDE))` and `reachability(src = All(CDE), dst = All(OutOfScope))` across all 256 IP protocols, all 65,536 L4 ports, ICMP types/codes, and **both IPv4 and IPv6**—catching classic **IPv6 shadow bypasses** where an SVI enforces `ip access-group` on IPv4 while leaving IPv6 router advertisements or connected IPv6 routing unfiltered.
- **Standby / Failover Path Soundness:** Re-evaluates segmentation across primary-link, MLAG peer, HSRP/VRRP standby, and HA-firewall failover states—catching drift where `fw-primary` blocks a path that `fw-secondary` or a backup WAN router permits!
- **Change-Triggered Re-Certification:** Wired into CI (`hcfg audit --compliance-pack pci-dss-4.0`), every PR touching a `Security-Impacting` NSC automatically re-proves Req 11.4.5/11.4.6 before merge.

### 2.3 Deep NSC Control-Quality Verification (`Req 1.2`, `1.3`, `1.4`, `2.2`, `4.2.1`, `10.2`–`10.4`)

| PCI DSS v4.0.1 Requirement | Subtle Failure Mode in Production Configs | How `hier_config` Detects & Remediates It |
|---|---|---|
| **Req 1.3.1 & 1.3.2** *(Inbound & Outbound CDE Restriction)* | Inbound `Corp -> CDE` is locked down, but outbound `CDE -> Internet/Corp` permits `tcp any any eq 443` or `ip any any`, enabling PAN exfiltration & C2 callbacks. | Evaluates egress `CDE -> ~CDE` ROBDD cubes against declared outbound conduits; flags overly broad destination CIDRs (`prefix_len < /24` or `0.0.0.0/0` without explicit proxy/FQDN enforcement). |
| **Req 1.3.4 & 1.4.2** *(Stateful Inspection — No Stateless ACK Bypass)* | Stateless router/SVI ACL uses `permit tcp any 10.cde.0.0/24 established` or `gt 1023`, allowing spoofed `TCP ACK`/`FIN` packets straight into CDE without an established session! | Uses `HeaderSpace` `VAR_TCP_FLAGS_BASE (313..=320)` vs. stateful `VAR_TRACKED (335)` to distinguish true stateful session tables (`ZonePolicyRule.stateful` / `ip inspect`) from stateless TCP-flag ACL rules at CDE boundaries. |
| **Req 1.4.3** *(Anti-Spoofing at Untrusted Boundaries)* | Missing ingress bogon/internal-IP anti-spoofing filter or `uRPF` on Internet/partner/wireless edges lets external packets spoof internal source IPs. | Verifies `uRPF` (`strict`/`feasible`) or explicit ingress ACLs denying RFC 1918 + owned internal/CDE source prefixes on all `L5_untrusted` / partner interfaces. |
| **Req 1.4.4** *(No Direct Untrusted Access to CHD Stores)* | Public VIP/DNAT rule forwards external traffic directly to a backend CDE database/card-store IP instead of terminating in a DMZ application/tokenization tier. | Traces post-DNAT/VIP targets via `PolicyPathQuestion`, asserting `Untrusted` sessions terminate strictly in `DMZ` zones and never directly in `pci_cde` storage subnets. |
| **Req 1.2.5 & 1.2.7** *(Port/Service Justification & 6-Month NSC Review)* | Temporary vendor/debug rules (`permit tcp any host 10.cde.1.5 eq 3389`) outlive their change window by years; undocumented services accumulate. | Parses inline rule `remark`/`comment` tags + `nsc_justifications.yaml`; fails CI on **unjustified CDE cubes** or **expired `approved_until` TTLs**, and combines `Safe Prune` + `OperationalStateBundle` zero-hit counters into an automated 6-month cleanup PR. |
| **Req 2.2, 4.2.1, 10.2–10.4** *(In-Scope NSC Hardening, Crypto & Logging)* | Telnet/HTTP/default SNMP left enabled on an in-scope switch; weak IKEv1/`3DES`/`SHA-1` on store IPsec VPNs; CDE catch-all `deny` missing `log` keyword; unreachable SIEM/NTP. | Scopes `ManagementPostureQuestion`, `CryptoPostureQuestion`, catch-all `AclLine.log` checks, and `verify_device_services` (`Syslog`, `NTP`, `TACACS+`) strictly to the computed in-scope (`CDE + Security-Impacting`) device set. |
| **Retail Store `P2PE` Archetype Symmetry** | 3,992 stores match the validated `P2PE` template, while 8 "snowflake" stores have a trunked VLAN or pharmacy/HVAC ACL drift breaking segmentation. | Combines `SiteSymmetryQuestion` with `PciScopeGraphQuestion` to certify the canonical store template once and isolate exact per-store compliance deviations in seconds. |

---

## 3. Purdue Model (`ISA-95` / `PERA`) & `IEC 62443` Deep-Dive Capabilities

### 3.1 Seven-Tier Vertical Hierarchy, Mandatory `L3.5 IDMZ` Termination & Horizontal Cell Micro-Zones

Industrial networks fail both **vertically** (IT/Internet jumping straight into control loops) and **horizontally** (ransomware spreading laterally across flat `/16` plant VLANs from Production Line 1 to Line 40):

```text
  [Level 5: Internet / Cloud / OEM Vendors]
                     |  (Inbound blocked; OEM SRA VPN terminates in L3.5 only)
                     v
  [Level 4: Enterprise IT (ERP / Corporate Users / Email)]
                     |  (Firewall Tier A — ZERO direct L4 -> L3/L2/L1/L0 transit!)
                     v
  [Level 3.5: Industrial DMZ (IDMZ) — Mandatory Session Termination]
  (PI-to-PI Replica Historian | Patch/AV Mirror | Jump/SRA Broker | IIoT Proxy)
                     |  (Firewall Tier B — Brokered / Unidirectional Conduits Only)
                     v
  [Level 3: Site Operations (Primary Historian, MES, Plant AD, Asset Mgmt)]
          /                              |                              \
         v                               v                               v
  +--------------------+       +--------------------+       +------------------------+
  | Cell A (L2->L1->L0)|  -X-  | Cell B (L2->L1->L0)|  -X-  | Safety Enclave (SIS)   |
  | Packaging Line 1   |       | Cold-Chain Glycol  |       | ESD / Burner Mgmt SL4  |
  | (HMI, PLC, Drives) |       | (BACnet / Modbus)  |       | (Read-Only Telemetry!) |
  +--------------------+       +--------------------+       +------------------------+
```

`PurdueConduitAuditQuestion` enforces five structural laws simultaneously:

1. **No Level-Skipping Bypass Law:** Any permitted flow between `L4/L5` and `L0/L1/L2/L3` that does not terminate inside `L3.5 IDMZ` is flagged as a **`CriticalPurdueBypass`** (including forgotten management VRF leaks, OOB console networks bridged to IT, or split-tunnel VPNs).
2. **Mandatory `L3.5 IDMZ` Session-Termination Law (`No Routed Transit`):** Proves `reachability(src = L4 ∪ L5, dst = L3 ∪ L2 ∪ L1 ∪ L0) == ∅` and `reachability(src = L3 ∪ L2 ∪ L1 ∪ L0, dst = L4 ∪ L5) == ∅` at Layer 3/4 (including across NAT/VIPs!). Legitimate data exchange must consist of two independent sessions (`L4 <-> IDMZ_Host` and `IDMZ_Host <-> L3_Host`).
3. **Horizontal Intra-Level Cell Isolation (`Cell_i -X-> Cell_j`):** Sub-partitions `L0`–`L2` into named **Manufacturing Cells / Substation Bays / Building Zones (`cell_id`)**. East-west reachability between distinct cells defaults to **`Deny`**, proving a compromised HMI or vendor laptop in `Cell_A` cannot reach PLCs in `Cell_B` unless an explicit inter-cell interlock conduit is declared.
4. **Safety-Instrumented System (`SIS` / `SL-T 4`) Write-Lock Law:** Proves `L3`, `L3.5`, `L4`, `L5`, and peer `L1/L2` process zones have **zero** reachability to `SIS` engineering/programming ports (or enforces unidirectional hardware data-diode / read-only function-code guards).
5. **Dual-Homed Host & Rogue Cellular Bypass Detection (`DualHomedBypassQuestion`):** Correlates `OperationalFactBundle` (`ARP`/`ND`, `MAC`, `LLDP`, multi-NIC host inventory) against zone assignments to catch Engineering Workstations (`EWS`), historians, or rogue cellular gateways with NICs attached to two different Purdue levels simultaneously—exposing physical air-gap/IDMZ bridges invisible to firewall config reviews alone.

### 3.2 Controlled Modern OT Exceptions: `L2.5` IIoT Edge Gateways & Time-Bounded OEM Vendor Access

Modern plants require cloud telemetry and remote OEM support without eroding `L0–L2` isolation:

- **`L2.5` IIoT Edge Gateway Invariants:** Models edge telemetry gateways (`MQTT`/`HTTPS`/`AMQP`/`OPC UA PubSub`) under three strict rules:
  1. **Zero Inbound Initiation from Cloud/IT:** `reachability(src = L4 ∪ L5, dst = L2_5_iiot, tcp_syn_untracked) == ∅`.
  2. **Egress Proxy Pinning:** Outbound `L2_5_iiot` flows may reach *only* declared proxy/broker endpoints in `L3.5 IDMZ` on `TCP/443` or `TCP/8883` (`MQTT-TLS`).
  3. **Non-Intrusive Southbound Collection:** `L2_5_iiot -> L1` is restricted to read-only telemetry ports/function-codes (or passive SPAN/tap interfaces), with zero access to PLC firmware/logic-upload services.
- **Time-Bounded OEM Vendor Access Conduits:** Audits remote vendor VPN/jump rules in `L3.5` to ensure each vendor group is pinned strictly to its contracted `cell_id` (never `L3` plant-wide or `L4` Corp IT) and flags any vendor access rule left enabled (`enabled == true` without an active maintenance window TTL).

### 3.3 Industrial Protocols, `IEC 62443` Security-Level (`SL-T`) Grading & Industrial L2 Rings

To model cell-level industrial switches and OT-aware firewalls with full fidelity, the roadmap layers four OT-specific extensions onto `hier_config_ir`, `hier_config_codecs`, `hier_config_topology`, and `hier_config_dataplane`:

| OT Capability | Concrete Modeling Scope | Operational Bug Caught |
|---|---|---|
| **Built-In Industrial Protocol & Function-Code Catalog** | Canonical definitions for `Modbus/TCP (502)`, `EtherNet/IP (TCP/44818, UDP/2222)`, `PROFINET (UDP/34964 + L2 0x8892)`, `S7comm / S7comm-plus (TCP/102)`, `OPC UA (4840)`, `DNP3 (20000)`, `IEC 60870-5-104 (2404)`, `IEC 61850 MMS (102) / GOOSE (L2 0x88B8) / SV (L2 0x88BA)`, `BACnet/IP (UDP/47808)`, and `HART-IP (5094)`—plus OT-DPI profiles (`read_only` vs. `write_control` vs. `program_firmware` on FortiOS, PAN-OS App-ID, Cisco Cyber Vision / ISA-3000). | Firewall permits `TCP/502` or `TCP/44818` from `L3` Historian to `L1` PLC *without* an OT-DPI `read-only` profile, unintentionally allowing `Write Multiple Registers (FC 16)` or PLC `STOP`/firmware downloads! |
| **Layer-2 EtherType Symbolic Dimension (`PROFINET` / `GOOSE`)** | Optional symbolic L2 `ethertype (16-bit)` & VLAN priority (`802.1p PCP`) filtering on switched L2 domains (`Layer2Topology` + MAC ACLs). | Real-time `IEC 61850 GOOSE` substation trip frames or `PROFINET RT` frames leaking across trunked VLANs or getting dropped by misconfigured switchport MAC ACLs / QoS CoS maps. |
| **`IEC 62443` `SL-T` vs. `SL-A` Conduit Grading** | Compares each conduit's **Achieved Security Level (`SL-A`)** against $\max(\text{SL-T}_{\text{src}}, \text{SL-T}_{\text{dst}})$ across `FR 1..7` (`SL1`: L3/L4 ACL; `SL2`: stateful inspection + auth + audit logging; `SL3`: OT protocol DPI / allowlist + `MACsec`/IPsec + MFA jump termination; `SL4`: unidirectional gateway / hardware data-diode + dual-diverse `min_cut >= 2`). | A conduit entering an `SL-T 3` chemical/power control zone uses only a stateless L3 switch ACL (`SL-A 1`), failing `IEC 62443-3-3` `SR 5.1 / SR 5.2` zone boundary requirements. |
| **Industrial L2 Ring Protocols & Switch Codecs** | Extend L2 loop/failover synthesis beyond RSTP/MSTP to **Media Redundancy Protocol (`MRP` IEC 62439-2: `MRM`/`MRC` roles)**, **Cisco Resilient Ethernet Protocol (`REP`)**, **Device Level Ring (`DLR`)**, and zero-loss **Parallel Redundancy Protocol (`PRP`) / `HSR` (`IEC 62439-3` LanA/LanB disjointness)** across Cisco Catalyst IE (`IOS-XE`), Hirschmann `HiOS`, Siemens `SCALANCE`, and Moxa/Rockwell switches. | Missing `MRP` Ring Manager (`MRM`), coupled RSTP + `REP` storm hazard, or `PRP` `LanA` and `LanB` accidentally cross-connected into the same switch/VLAN (destroying zero-recovery-time redundancy). |

### 3.4 Plant-Safe "Zero-Blip" OT Change Guardrails (`S_0..S_k`)

In IT networks, a 200 ms transient ACL reload causes a harmless TCP retransmission; in `L0–L2` real-time I/O (`PROFINET`, `CIP Motion`, `GOOSE`), a **30–50 ms packet loss window trips physical drives and halts production lines**.

Combining [Semantic Compliance Workflows](../roadmap/neutral-compliance-workflows.md) (`S_0 -> S_1 -> ... -> S_k`) with Purdue zone metadata enforces **Plant-Safe Change Gating**:

- Any remediation touching `L0`–`L2` or `SIS` devices must satisfy **`decreased_reachability(S_0, S_i) ∩ active_ot_conduits == ∅` at every intermediate CLI line `S_i`** (auto-synthesizing make-before-break ACL/VLAN sequences or blocking in-band push outside declared plant turnaround windows).

---

## 4. Visualization, CLI & Phased Delivery

### 4.1 7th `VisualGraph` Semantic Lens: `Compliance & Purdue / CDE Conduits`

Extend `crates/hier_config_viz` and `hier_config_ui` with a dedicated **Compliance & Conduit Lens**:

- **Purdue Swimlanes & CDE Enclaves:** Deterministic horizontal swimlanes (`L5` top → `L4` → `L3.5 IDMZ` → `L3` → `L2/L1/L0` grouped into per-`cell_id` compound boxes + orthogonal `SIS` & `PCI CDE` red-bordered vaults).
- **Color-Coded Conduit Edges:** Emerald = verified stateful/encrypted conduit within `SL-T` & justified TTL; Amber = conditional/expiring exception (`< 30d`) or `SL-A < SL-T`; Bold Rose = **unauthorized scope-contagion / Purdue level-skipping / stateless-`ACK` / IPv6 shadow path** (clickable directly into Reachability Studio witness playback and `WorkflowRemediation` fix preview!).

### 4.2 Two-Stage Roadmap Split (Immediate Wave 2 Win vs. Deep OT Fieldbus Wave 4)

To maximize immediate enterprise value without waiting on specialized industrial switch captures, delivery splits cleanly across **Wave 2** and **Wave 4** in the [Master Prioritized Backlog](../roadmap/prioritized-master-backlog.md):

| Stage | Backlog ID | Confidence | What Ships & Why It's Ready |
|---|---:|---:|---|
| **Stage 1: Core PCI DSS v4.0.1 & Purdue `L0–L5` / `IDMZ` / Cell Engine** | **Wave 2 (`2.11`)** | **93%** | `ZoneAndConduitPolicy`, 3-tier `PciScopeGraphQuestion` + Scope-Reduction Optimizer, continuous dual-stack + $N-1$ `Req 11.4.5/11.4.6` proofs, stateless-`TCP established` masquerade detection (`VAR_TCP_FLAGS` vs. `VAR_TRACKED`), outbound CDE & DMZ-termination checks, rule-justification/TTL ledger + 6-month `Req 1.2.7` prune pack, Purdue `L0–L5` + mandatory `L3.5 IDMZ` termination + horizontal `cell_id` + `SIS` + `L2.5 IIoT` + `DualHomedBypassQuestion`, `Compliance` `VisualGraph` lens, and signed QSA/NERC-CIP evidence bundles. *(100% buildable on today's 336-bit ROBDD, `Layer2Topology`, `ManagementConfig`, and `OperationalFactBundle`!)* |
| **Stage 2: Deep Industrial Fieldbus, OT-DPI Function Codes & Industrial L2 Rings** | **Wave 4 (`4.5`)** | **82%** | L2 `ethertype` (`PROFINET 0x8892`, `GOOSE 0x88B8`, `SV 0x88BA`) symbolic filtering, OT-DPI read/write/program function-code modeling (`Modbus`, `CIP`, `S7comm`, `DNP3`, `IEC-104`, `MMS`), `IEC 62443 SL-T 1..4` vs. `SL-A` conduit grading, industrial ring protocols (`MRP`, `REP`, `DLR`, `PRP`/`HSR` LanA/LanB disjointness), and Hirschmann `HiOS` / Siemens `SCALANCE` / Cisco Catalyst IE codecs. |

---

## 5. Implementation Status (Stage 1 / `2.11`)

Stage 1 ships in `crates/hier_config_compliance/src/segmentation/`. It deviates from
this specification in the following ways:

- **Policy format:** JSON (`schema_version: 1`), not YAML, so no new runtime
  dependency is needed. Selectors are `prefix=`, `device=`, `interface=`, `vrf=`,
  `vlan=`, `description=`, `fw_zone=`, and `host=` (globs are supported).
- **Engine surfaces:** questions `segmentation_audit`, `segmentation_proofs`,
  `pci_scope`, `scope_reduction`, and `segmentation_prune_pack`; assertion
  `segmentation_compliant` (`fail_on`, default `high`); REST
  `POST /api/v1/snapshots/{id}/segmentation` (`views`: `audit`, `scope`, `prune`,
  `evidence`, `viz`, `all`); MCP `segmentation_audit`; CLI
  `hcfg segmentation <snapshot> --policy zones.json --view audit|proofs|scope|reduction|prune|evidence`.
  Segmentation questions always evaluate the whole snapshot, because a partial-fleet
  isolation proof would be unsound.
- **Evidence:** `hier_config.segmentation_evidence/v1` bundles bind policy, per-device
  config digests, report, and scope by SHA-256. `hcfg segmentation --view evidence --sign`
  adds an HMAC-SHA256 signature (key from `HC_SEGMENTATION_KEY`), and `--verify` checks
  it. REST/MCP bundles are unsigned.
- **Visualization:** the 7th `compliance` lens groups policy-enforcement points vs
  transit devices without a policy. `views: ["viz"]` returns a `ComplianceOverlay`;
  `hier_config_viz::apply_compliance_overlay` regroups nodes by PCI tier and marks leak
  witness hops. Per-level Purdue swimlanes and the Studio UI policy upload are not yet
  built.
- **Not yet built:** `SL-T` vs `SL-A` grading, IDS/IPS placement, utilization-aware
  optimizer scoring, and OT-DPI function codes (Stage 2). See the
  [gap register](pci-purdue-traceability.md#4-gap-register).
