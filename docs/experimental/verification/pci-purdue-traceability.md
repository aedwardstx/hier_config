# PCI DSS & Purdue / `IEC 62443` Requirements Traceability

> **Status:** Living compliance register for roadmap item **2.11** (PCI DSS v4.0.1 3-tier
> scope graph, dual-stack / `N-1` Req 11.4.5 proofs, Purdue L0–L5 + L3.5 IDMZ conduit
> engine). Companion to the design specification
> [PCI DSS v4.0.1 & Purdue OT Segmentation](pci-and-purdue-segmentation.md).
>
> **Enforced by:** `crates/hier_config_compliance/tests/segmentation_traceability.rs`
> parses this page. CI fails if a row cites an unknown check, if a segmentation check is
> mapped to no requirement, if a deficient row lacks a tracked gap, or if a standard's
> top-level requirement families are not all accounted for.

This page records, requirement by requirement, whether the `hier_config` segmentation
capability (`hier_config_compliance::segmentation`, surfaced through runtime questions,
`hcfg segmentation`, REST `POST /api/v1/snapshots/{id}/segmentation`, MCP
`segmentation_audit`, and the `compliance` topology lens) satisfies each requirement of
the tracked standards. It records our confidence in that determination and, where a gap
exists, why it exists and which follow-up item tracks it.

!!! warning "Not a compliance attestation"
    `hier_config` verifies **network configuration evidence**. A row marked `satisfied`
    means the tool automatically and repeatably verifies the network-verifiable intent
    of the requirement for every device in the snapshot. It does **not** mean an entity
    is compliant. Only a QSA (PCI) or the asset owner and assessor (`IEC 62443`) can
    make that determination. Requirement numbers and titles are paraphrased; check them
    against the official text before relying on them.

## 1. Standards Register

Only current, in-force editions are tracked. Legacy editions (for example PCI DSS
v3.2.1 and v4.0, both retired) are deliberately excluded. When a new edition is
published, add a row with status `future`, copy the affected requirement rows under its
new ID, and re-evaluate them. Switch it to `current` (and the older edition to
`retired`, then delete its rows) on the standard's effective date.

| ID | Standard | Edition | Publisher | Status | Notes |
|---|---|---|---|---|---|
| `PCI-4.0.1` | PCI Data Security Standard | v4.0.1 (June 2024) | PCI Security Standards Council | current | All future-dated v4.0 requirements became mandatory on 2025-03-31. |
| `62443-3-3` | ISA/IEC 62443-3-3: System security requirements and security levels | 2013 (Ed. 1.0; ANSI/ISA-62443-3-3-2013) | ISA / IEC | current | Foundational Requirements FR 1–FR 7 and their System Requirements (SR). |
| `62443-3-2` | ISA/IEC 62443-3-2: Security risk assessment for system design | 2020 (Ed. 1.0) | ISA / IEC | current | Zone and Conduit Requirements ZCR 1–ZCR 7. |
| `PURDUE-P1` | Purdue Enterprise Reference Architecture segmentation profile | Profile v1 (IEC 62264-1:2013 levels + L3.5 IDMZ / L2.5 IIoT conventions) | hier_config (derived) | current | Purdue is a reference model, not a normative standard; PRD-1 to PRD-10 are the testable laws `hier_config` enforces. |

Related standards **not tracked** (no network-configuration-verifiable content in scope
of this capability): ISA/IEC 62443-2-1 (asset-owner security program), 62443-2-4
(service-provider requirements), 62443-4-1 / 4-2 (product development and component
requirements), PCI PIN, PCI P2PE, PCI 3DS, PCI Secure Software / SLC.

## 2. Vocabulary

| Field | Values | Meaning |
|---|---|---|
| Relevance | `core` | Network segmentation is the substance of the requirement. |
| | `supporting` | Network configuration provides part of the evidence. |
| | `none` | Organizational, physical, application, data-at-rest, or identity requirement. No network-configuration evidence is possible. |
| Status | `satisfied` | Automatically and repeatably verified for every modeled device. |
| | `partial` | Some aspects are verified; the rationale says which parts are not. |
| | `deficient` | Relevant but not verified today. Always references a tracked `GAP-NN`. |
| | `not_applicable` | Outside what a network-configuration verifier can determine (relevance `none`). |
| Confidence | `high` / `medium` / `low` | Confidence in **our determination**. For `satisfied` rows it also reflects fidelity limits (for example dependence on accurate zone selectors or host inventory). |
| Capabilities | check IDs and engine outputs | The [segmentation checks](#5-capability-index) and engine outputs (`segmentation_proofs`, `pci_scope`, `scope_reduction`, `segmentation_prune_pack`, `evidence_bundle`, `compliance_lens`, `zone_policy`) that produce the evidence. |

Whole ranges may be dispositioned in one row (for example `3` for all of Requirement 3,
or `12.6-12.10`).

## 3. Requirement Traceability

### 3.1 PCI DSS v4.0.1

| Std | Requirement | Title | Relevance | Status | Confidence | Capabilities | Rationale / deficiency |
|---|---|---|---|---|---|---|---|
| `PCI-4.0.1` | 1.1 | Processes and mechanisms for NSCs defined and understood | none | not_applicable | high | — | Governance (documented policies, assigned roles). Organizational; no config evidence. |
| `PCI-4.0.1` | 1.2.1 | Configuration standards for NSC rulesets defined, implemented, maintained | supporting | partial | medium | `zone_policy`, `in_scope_hardening` | The zone/conduit policy is a machine-checked ruleset standard, and in-scope devices are hardened. Rulesets on non-modeled NSCs (cloud SGs outside the snapshot, host firewalls) are not covered. |
| `PCI-4.0.1` | 1.2.2 | Changes to network connections and NSC configurations follow change control | supporting | partial | medium | `conduit_justification`, `evidence_bundle` | Every conduit carries owner, ticket, and justification, and evidence bundles pin each change's before/after state. The approval workflow itself lives outside hier_config. |
| `PCI-4.0.1` | 1.2.3 | Accurate network diagram(s) of all connections between CDE and other networks | core | satisfied | medium | `compliance_lens`, `pci_scope` | The `compliance` lens renders config-derived topology with PCI tiers and leak paths, so diagrams cannot drift from configs. Accuracy is bounded by snapshot completeness and L1 discovery. |
| `PCI-4.0.1` | 1.2.4 | Accurate data-flow diagram(s) of account data flows | supporting | deficient | high | `zone_policy` | Conduits document permitted network flows but not which flows carry account data. **GAP-01**. |
| `PCI-4.0.1` | 1.2.5 | All allowed services, protocols, ports identified, approved, with business need | core | satisfied | high | `conduit_justification`, `conduit_overly_broad`, `zone_isolation`, `segmentation_prune_pack` | Every permitted inter-zone flow must match a justified conduit with explicit services. Any other reachable flow is a proven leak, and stale permits are pruned. |
| `PCI-4.0.1` | 1.2.6 | Security features for insecure services, protocols, ports | supporting | partial | medium | `conduit_cleartext` | Cleartext services on CDE/encryption-required conduits are flagged. Compensating features (for example tunnel encryption around a cleartext protocol) are not recognized. |
| `PCI-4.0.1` | 1.2.7 | NSC configurations reviewed at least every six months | core | satisfied | high | `conduit_review_overdue`, `conduit_expired` | The default review interval is 180 days (`DEFAULT_REVIEW_INTERVAL_DAYS`). Expired approvals that still pass traffic are flagged and fed to the prune pack. |
| `PCI-4.0.1` | 1.2.8 | NSC configuration files secured and consistent with active configuration | supporting | deficient | medium | — | The segmentation engine evaluates one configuration per device and does not compare startup with running configuration. **GAP-02**. |
| `PCI-4.0.1` | 1.3.1 | Inbound traffic to the CDE restricted to necessary; all else denied | core | satisfied | high | `segmentation_proofs`, `zone_isolation`, `pci_inbound_contagion`, `shared_l2_domain`, `stateless_established` | Symbolic BDD proofs cover all IPv4 and IPv6 headers (not sampled), with concrete counterexample flows. Shared L2 domains are flagged as scope contagion. |
| `PCI-4.0.1` | 1.3.2 | Outbound traffic from the CDE restricted to necessary; all else denied | core | satisfied | high | `segmentation_proofs`, `pci_outbound_egress`, `conduit_overly_broad` | Same proof machinery in the egress direction. |
| `PCI-4.0.1` | 1.3.3 | NSCs between all wireless networks and the CDE | core | satisfied | medium | `pci_wireless_to_cde` | Proven for every zone declared `kind: wireless`. Wireless networks that are not declared are only surfaced indirectly via `unzoned_network`. |
| `PCI-4.0.1` | 1.4.1 | NSCs between trusted and untrusted networks | core | satisfied | high | `pci_untrusted_to_cde`, `zone_isolation` | Untrusted zones (Purdue L5) are proven isolated from the CDE except via declared DMZ conduits. |
| `PCI-4.0.1` | 1.4.2 | Inbound from untrusted limited to authorized public services and stateful responses | core | satisfied | medium | `pci_untrusted_to_cde`, `conduit_stateless`, `stateless_established` | Stateful tracking on each conduit's enforcement path is verified, and spoofable `established`/TCP-flag permits are flagged. Vendor-specific session semantics beyond the dataplane model lower confidence. |
| `PCI-4.0.1` | 1.4.3 | Anti-spoofing measures detect and block forged source IPs | core | partial | medium | `anti_spoofing_missing` | Checks for uRPF or ingress anti-spoofing filters on untrusted-facing interfaces. Whether a filter covers every bogon/internal range is not proven. |
| `PCI-4.0.1` | 1.4.4 | System components storing cardholder data not directly accessible from untrusted networks | core | satisfied | medium | `pci_untrusted_to_cde`, `segmentation_proofs` | Holds for storage hosts inside CDE zone selectors. Confidence depends on accurate selectors. |
| `PCI-4.0.1` | 1.4.5 | Disclosure of internal IP addresses and routing information restricted | supporting | deficient | medium | — | CDE prefix advertisement to untrusted routing peers and NAT hiding are not evaluated. **GAP-03**. |
| `PCI-4.0.1` | 1.5.1 | Security controls on devices connecting to both untrusted networks and the CDE | supporting | partial | low | `dual_homed_host` | Dual-homed hosts present in the snapshot host inventory are detected. Endpoint firewall configuration is not modeled. |
| `PCI-4.0.1` | 2.1 | Processes for secure configuration defined and understood | none | not_applicable | high | — | Governance (documented policies, procedures, and roles); organizational only. |
| `PCI-4.0.1` | 2.2.1 | Configuration standards developed, implemented, maintained | supporting | partial | medium | `in_scope_hardening` | Management-plane hardening of in-scope network devices is checked. Servers and POS endpoints are out of reach. |
| `PCI-4.0.1` | 2.2.2 | Vendor default accounts managed | supporting | deficient | medium | — | Default credentials are not checked on in-scope network devices. **GAP-08**. |
| `PCI-4.0.1` | 2.2.3 | Primary functions requiring different security levels managed | none | not_applicable | medium | — | Host workload co-residency. Not visible in network configuration. |
| `PCI-4.0.1` | 2.2.4-2.2.5 | Only necessary services enabled; insecure services justified | supporting | partial | medium | `in_scope_hardening` | Telnet and HTTP management APIs on in-scope devices are flagged. Other device services (for example finger, small servers) are not yet enumerated. |
| `PCI-4.0.1` | 2.2.6 | System security parameters configured to prevent misuse | none | not_applicable | medium | — | OS/application parameter baselines. Outside the network IR. |
| `PCI-4.0.1` | 2.2.7 | All non-console administrative access encrypted with strong cryptography | supporting | partial | medium | `in_scope_hardening` | Flags telnet, SSHv1, cleartext HTTP management, and SNMP communities without v3-only. Cipher-suite strength and TLS versions are not evaluated (**GAP-09**). |
| `PCI-4.0.1` | 2.3 | Wireless environments: vendor defaults changed | none | not_applicable | medium | — | WLAN controller/AP security settings are outside the modeled IR. |
| `PCI-4.0.1` | 3 | Protect stored account data (all of Requirement 3) | none | not_applicable | high | — | Data-at-rest retention, masking, and key management. |
| `PCI-4.0.1` | 4.1 | Processes for strong cryptography in transmission defined | none | not_applicable | high | — | Governance (documented policies, procedures, and roles); organizational only. |
| `PCI-4.0.1` | 4.2.1 | Strong cryptography for PAN over open, public networks | supporting | partial | low | `conduit_cleartext`, `in_scope_hardening` | Cleartext services on CDE conduits are flagged. Payload encryption at the application layer, certificate validity, and protocol versions are not observable. |
| `PCI-4.0.1` | 4.2.2 | PAN secured in end-user messaging | none | not_applicable | high | — | End-user messaging technologies; outside network configuration. |
| `PCI-4.0.1` | 5 | Protect systems and networks from malicious software (all of Requirement 5) | none | not_applicable | high | — | Anti-malware on hosts; not observable in network configuration. |
| `PCI-4.0.1` | 6.1-6.4 | Secure software development, vulnerabilities, public-facing web apps | none | not_applicable | high | — | Software development lifecycle; not observable in network configuration. |
| `PCI-4.0.1` | 6.5.1-6.5.2 | Changes managed; PCI DSS requirements confirmed after significant change | supporting | partial | medium | `evidence_bundle`, `segmentation_proofs` | The `segmentation_compliant` assertion gates each change in CI, and signed evidence bundles document post-change confirmation. The change-approval process is external. |
| `PCI-4.0.1` | 6.5.3 | Pre-production environments separated from production | supporting | partial | medium | `zone_isolation` | Proven when pre-production and production are declared as zones. Not inferred automatically. |
| `PCI-4.0.1` | 6.5.4-6.5.6 | Separation of duties; no live PAN in pre-production; test data removed | none | not_applicable | high | — | Process and data controls. |
| `PCI-4.0.1` | 7 | Restrict access by business need to know (all of Requirement 7) | none | not_applicable | high | — | Identity and access-control models. Network conduits are not user entitlements. |
| `PCI-4.0.1` | 8 | Identify users and authenticate access (all of Requirement 8) | none | not_applicable | medium | — | Identity and MFA. The optimizer can propose `insert_jump_host`, but MFA enforcement is not observable. |
| `PCI-4.0.1` | 9 | Restrict physical access (all of Requirement 9) | none | not_applicable | high | — | Physical security controls; not observable in configuration. |
| `PCI-4.0.1` | 10.1 | Processes for logging defined | none | not_applicable | high | — | Governance (documented policies, procedures, and roles); organizational only. |
| `PCI-4.0.1` | 10.2.1 | Audit logs enabled and active | supporting | partial | medium | `boundary_deny_logging` | Zone-boundary ACLs must end with a logged explicit deny. Device-level audit logging configuration is not checked. |
| `PCI-4.0.1` | 10.2.2-10.5 | Audit log content, protection, review, retention | none | not_applicable | high | — | SIEM-side log content, protection, review, and retention controls. |
| `PCI-4.0.1` | 10.6.1-10.6.3 | Time synchronization | supporting | partial | medium | `security_service_placement` | NTP, syslog, AAA, DNS, and SNMP servers used by in-scope devices must sit in trusted, zoned networks. NTP authentication and source hierarchy are not evaluated. |
| `PCI-4.0.1` | 10.7 | Failures of critical security control systems detected and responded to | none | not_applicable | high | — | Operational monitoring. |
| `PCI-4.0.1` | 11.1-11.3 | Security testing processes; wireless AP detection; vulnerability scans | none | not_applicable | high | — | RF scanning and vulnerability scanning are not configuration analysis. |
| `PCI-4.0.1` | 11.4.1-11.4.4 | Penetration testing methodology, internal/external tests, remediation | none | not_applicable | medium | — | Proven counterexample flows can seed penetration-test targeting but do not replace it. |
| `PCI-4.0.1` | 11.4.5 | Segmentation controls tested at least every 12 months and after changes | core | partial | high | `segmentation_proofs`, `failover_isolation`, `pci_inbound_contagion`, `pci_outbound_egress`, `evidence_bundle` | Exhaustive dual-stack proofs for every ordered zone pair, plus optional `N-1` failover proofs. This is stronger coverage than sampled testing and can run on every change. The requirement prescribes penetration testing, so assessors may still require active tests. Remote (REST/MCP) bundles are unsigned (**GAP-05**). |
| `PCI-4.0.1` | 11.4.6 | Service providers: segmentation tested every six months | core | partial | high | `segmentation_proofs`, `evidence_bundle` | Same as 11.4.5. Cadence is a scheduling concern. |
| `PCI-4.0.1` | 11.4.7 | Multi-tenant service providers support customer penetration testing | none | not_applicable | high | — | Contractual and process requirement. |
| `PCI-4.0.1` | 11.5.1 | Intrusion detection/prevention at CDE perimeter and critical points | supporting | deficient | medium | — | IDS/IPS placement on CDE-boundary paths is not modeled. **GAP-04**. |
| `PCI-4.0.1` | 11.5.2-11.6.1 | Change-detection on critical files; payment-page tamper detection | none | not_applicable | high | — | File integrity monitoring and browser-side controls. |
| `PCI-4.0.1` | 12.1-12.4 | Security policy, acceptable use, risk analysis, executive responsibility | none | not_applicable | high | — | Governance (documented policies, procedures, and roles); organizational only. |
| `PCI-4.0.1` | 12.5.1 | Inventory of in-scope system components maintained | core | satisfied | medium | `pci_scope`, `unzoned_network` | Three-tier scope (CDE / connected-to / out-of-scope) is computed for zones, devices, hosts, and security services. Host coverage depends on snapshot inventory. |
| `PCI-4.0.1` | 12.5.2 | Scope documented and confirmed annually and on significant change | core | partial | medium | `pci_scope`, `scope_reduction`, `evidence_bundle`, `zone_unattached`, `zone_overlap` | Scope, pivots, and reduction candidates are reproducible and signed. Account-data flows (**GAP-01**) and optimizer utilization checks (**GAP-07**) are missing. |
| `PCI-4.0.1` | 12.5.2.1 | Service providers: scope confirmed every six months | core | partial | medium | `pci_scope`, `evidence_bundle` | Same evidence as 12.5.2; the six-month cadence is a scheduling concern. |
| `PCI-4.0.1` | 12.5.3 | Significant organizational changes trigger scope review | none | not_applicable | high | — | Organizational process; no network-configuration evidence. |
| `PCI-4.0.1` | 12.6-12.10 | Awareness, personnel screening, TPSP management, incident response | none | not_applicable | high | — | Organizational process; no network-configuration evidence. |
| `PCI-4.0.1` | A1 | Additional requirements for multi-tenant service providers | supporting | not_applicable | medium | — | Tenant separation could be modeled as per-tenant zones, but no multi-tenant profile is evaluated today. |
| `PCI-4.0.1` | A2 | SSL/early TLS for card-present POS POI terminals | none | not_applicable | high | — | Terminal protocol versions are not observable in network configuration. |
| `PCI-4.0.1` | A3.1 | DESV: PCI DSS compliance program | none | not_applicable | high | — | Governance (documented policies, procedures, and roles); organizational only. |
| `PCI-4.0.1` | A3.2.1 | DESV: scope documented and confirmed quarterly | core | partial | medium | `pci_scope`, `evidence_bundle` | As 12.5.2. A quarterly cadence is trivially met by CI runs. |
| `PCI-4.0.1` | A3.2.4 | DESV: segmentation penetration testing every six months | core | partial | high | `segmentation_proofs`, `failover_isolation`, `evidence_bundle` | Same proofs and caveats as 11.4.5, on a six-month cadence. |
| `PCI-4.0.1` | A3.2.2-A3.2.3, A3.2.5-A3.5 | DESV: other scope, logical access, PAN discovery, monitoring | none | not_applicable | medium | — | Process, data-discovery, and monitoring controls. |

### 3.2 ISA/IEC 62443-3-3:2013

| Std | Requirement | Title | Relevance | Status | Confidence | Capabilities | Rationale / deficiency |
|---|---|---|---|---|---|---|---|
| `62443-3-3` | SR 1.1-SR 1.12 | FR 1 Identification and authentication control | none | not_applicable | high | — | Human, software, and device identity. |
| `62443-3-3` | SR 1.13 | Access via untrusted networks | core | satisfied | medium | `purdue_level_skip`, `purdue_conduit_illegal`, `pci_untrusted_to_cde` | L5 to L0–L3 access must terminate in the L3.5 IDMZ (PRD-2, PRD-3). Approval of individual access requests is out of band. |
| `62443-3-3` | SR 2.1-SR 2.7, SR 2.9-SR 2.12 | FR 2 Use control (authorization, wireless use, mobile code, sessions, non-repudiation) | none | not_applicable | high | — | Endpoint and user-session controls. |
| `62443-3-3` | SR 2.8 | Auditable events | supporting | partial | medium | `boundary_deny_logging` | Logged final deny at zone boundaries. Event categories beyond ACL denies are not evaluated. |
| `62443-3-3` | SR 3.1 | Communication integrity | supporting | partial | low | `conduit_cleartext` | Cleartext services on encryption-required conduits are flagged. Integrity mechanisms (MACsec, IPsec AH/ESP) are not credited per conduit. |
| `62443-3-3` | SR 3.2-SR 3.9 | FR 3 System integrity (malware, verification, software integrity, input validation) | none | not_applicable | high | — | Host and application integrity. |
| `62443-3-3` | SR 4.1 | Information confidentiality | supporting | partial | low | `conduit_cleartext` | Same evidence and limits as SR 3.1 (cleartext conduit services only). |
| `62443-3-3` | SR 4.2-SR 4.3 | Information persistence; use of cryptography | none | not_applicable | medium | — | Data at rest and cryptographic module selection. |
| `62443-3-3` | SR 5.1 | Network segmentation (incl. RE 1-RE 3) | core | satisfied | high | `segmentation_proofs`, `zone_isolation`, `purdue_level_skip`, `purdue_cell_breach`, `purdue_sis_exposure`, `shared_l2_domain` | Logical segmentation is proven exhaustively per zone pair and family. RE 2 (independence from non-control networks) maps to PRD-2. RE 3 (critical network isolation) maps to PRD-5. Physical segmentation is credited only through L1 topology when present. |
| `62443-3-3` | SR 5.2 | Zone boundary protection (incl. RE 1 deny-by-default) | core | partial | medium | `zone_isolation`, `conduit_stateless`, `purdue_conduit_illegal`, `conduit_overly_broad`, `failover_isolation` | Deny-by-default (RE 1) and allow-by-exception are proven, and `N-1` failover isolation is verified. RE 2 island mode and RE 3 fail-close are not modeled. **GAP-06**. |
| `62443-3-3` | SR 5.3 | General-purpose person-to-person communication restrictions | supporting | partial | low | `conduit_overly_broad`, `purdue_conduit_illegal` | Broad conduits and illegal Purdue conduits are flagged. Application-layer messaging (email, chat) cannot be distinguished at L3/L4. **GAP-11**. |
| `62443-3-3` | SR 5.4 | Application partitioning | none | not_applicable | medium | — | Host and application design. |
| `62443-3-3` | SR 6.1-SR 6.2 | Audit log accessibility; continuous monitoring | supporting | partial | low | `security_service_placement`, `boundary_deny_logging` | Monitoring services used by in-scope devices must sit in trusted zones. Monitoring efficacy is out of band. |
| `62443-3-3` | SR 7.1-SR 7.5 | DoS protection, resource management, backup, recovery, emergency power | none | not_applicable | medium | — | Availability engineering outside segmentation. |
| `62443-3-3` | SR 7.6 | Network and security configuration settings | supporting | partial | medium | `in_scope_hardening`, `zone_policy` | Machine-checked policy plus management-plane hardening of in-scope devices. |
| `62443-3-3` | SR 7.7 | Least functionality | supporting | partial | medium | `in_scope_hardening`, `conduit_overly_broad`, `segmentation_prune_pack` | Unneeded management services and stale conduit permits are flagged and pruned. |
| `62443-3-3` | SR 7.8 | Control system component inventory | supporting | satisfied | medium | `pci_scope`, `unzoned_network`, `zone_unattached` | Zone-tagged asset inventory derived from configs. Host completeness depends on inventory sources. |
| `62443-3-3` | SL vectors | Security-level capability (SL-C) vs target (SL-T) per zone | supporting | deficient | high | `zone_policy` | `iec_security_level_target` is recorded per zone but not graded against the verified controls. **GAP-10**. |

### 3.3 ISA/IEC 62443-3-2:2020

| Std | Requirement | Title | Relevance | Status | Confidence | Capabilities | Rationale / deficiency |
|---|---|---|---|---|---|---|---|
| `62443-3-2` | ZCR 1 | Identify the system under consideration (SUC) | supporting | partial | medium | `zone_policy`, `unzoned_network`, `zone_unattached` | The policy plus snapshot defines the SUC boundary, and routed networks outside any zone are surfaced. Non-network assets are out of reach. |
| `62443-3-2` | ZCR 2 | Initial cybersecurity risk assessment | none | not_applicable | high | — | Risk-assessment methodology; organizational process. |
| `62443-3-2` | ZCR 3 | Partition the SUC into zones and conduits (ZCR 3.1-3.7) | core | satisfied | high | `zone_policy`, `zone_isolation`, `zone_overlap`, `purdue_level_skip`, `purdue_sis_exposure`, `pci_wireless_to_cde`, `pci_untrusted_to_cde`, `dual_homed_host`, `shared_l2_domain` | Zones and conduits are declared and then proven against the configuration: business vs control separation (3.2), safety separation (3.3), wireless (3.5), external networks (3.6), and conduit connectivity (3.7). Temporarily connected devices (3.4) are covered only when declared as a zone. |
| `62443-3-2` | ZCR 4 | Risk comparison | none | not_applicable | high | — | Risk-assessment methodology; organizational process. |
| `62443-3-2` | ZCR 5 | Detailed cybersecurity risk assessment | supporting | deficient | medium | `zone_policy` | SL-T is captured but not compared with achieved controls. **GAP-10**. |
| `62443-3-2` | ZCR 6 | Document cybersecurity requirements, assumptions, constraints | core | satisfied | medium | `zone_policy`, `conduit_justification`, `evidence_bundle` | The policy is the requirements document, conduits carry justification and owners, and evidence bundles bind policy, snapshot, and results by SHA-256. |
| `62443-3-2` | ZCR 7 | Asset owner approval | none | not_applicable | high | — | Organizational sign-off. HMAC-signed bundles can carry the approver's key ID. |

### 3.4 Purdue Segmentation Profile (PRD)

| Std | Requirement | Title | Relevance | Status | Confidence | Capabilities | Rationale / deficiency |
|---|---|---|---|---|---|---|---|
| `PURDUE-P1` | PRD-1 | Every OT network belongs to exactly one zone | core | satisfied | high | `unzoned_network`, `zone_unattached`, `zone_overlap` | Unassigned, empty, and overlapping zones are all reported. |
| `PURDUE-P1` | PRD-2 | No direct IT/Internet (L4/L5) ↔ OT (L0-L3) traffic | core | satisfied | high | `purdue_level_skip`, `purdue_conduit_illegal`, `segmentation_proofs` | Proven reachability, plus conduit-legality laws on declared conduits. |
| `PURDUE-P1` | PRD-3 | IT↔OT flows terminate in the L3.5 IDMZ | core | partial | medium | `purdue_level_skip`, `purdue_conduit_illegal` | Conduits must land in the IDMZ. Broker/proxy termination (no IP forwarding through the IDMZ host) is not observable. |
| `PURDUE-P1` | PRD-4 | Manufacturing cells are horizontally isolated | core | satisfied | high | `purdue_cell_breach`, `shared_l2_domain` | Cell-to-cell reachability without a declared interlock conduit is a proven leak. |
| `PURDUE-P1` | PRD-5 | Safety-instrumented systems isolated; read-only access only | core | partial | medium | `purdue_sis_exposure`, `purdue_conduit_illegal` | Reachability into SIS is proven. Read vs write semantics (for example Modbus function codes) are not expressible in L4 policy. **GAP-11**. |
| `PURDUE-P1` | PRD-6 | No dual-homed hosts bridging zones | core | satisfied | medium | `dual_homed_host`, `shared_l2_domain` | Depends on host inventory completeness. |
| `PURDUE-P1` | PRD-7 | L2.5 IIoT gateways connect outbound to IDMZ only, on 443/8883 | core | satisfied | medium | `purdue_iiot_inbound`, `purdue_conduit_illegal` | Inbound sessions to IIoT are proven absent, and illegal IIoT conduits are flagged. |
| `PURDUE-P1` | PRD-8 | Vendor remote access is time-bounded and pinned | core | satisfied | medium | `conduit_expired`, `conduit_review_overdue`, `purdue_conduit_illegal`, `segmentation_prune_pack` | Expired vendor conduits that still pass traffic are flagged and pruned. Session-time enforcement on the access broker is out of band. |
| `PURDUE-P1` | PRD-9 | Every conduit documented, owned, and reviewed | core | satisfied | high | `conduit_justification`, `conduit_review_overdue`, `conduit_overly_broad` | Ledger checks on every conduit. |
| `PURDUE-P1` | PRD-10 | Stateful enforcement at every level boundary | core | satisfied | medium | `conduit_stateless`, `stateless_established` | Stateful tracking is verified on enforcement paths, and implicit conntrack on zone-less devices is excluded. Vendor-specific inspection depth is not modeled. |

## 4. Gap Register

Every `deficient` row references a gap. Partial rows may reference one as well.

| Gap | Summary | Affects | Proposed follow-up |
|---|---|---|---|
| GAP-01 | No account-data-flow model on conduits | PCI 1.2.4, 12.5.2 | Add `data_classes` (for example `pan`, `sad`) to conduits and render data-flow diagrams in the `compliance` lens. |
| GAP-02 | Startup vs running configuration consistency not evaluated | PCI 1.2.8 | Ingest both configs per device and reuse `WorkflowRemediation` to report drift on in-scope NSCs. |
| GAP-03 | Internal address / routing disclosure not evaluated | PCI 1.4.5 | Prove CDE prefixes are not advertised to untrusted BGP/IGP peers and are NAT-hidden on egress. |
| GAP-04 | IDS/IPS placement not modeled | PCI 11.5.1 | Model inline IPS / SPAN / TAP security services and prove every CDE-boundary path traverses one. |
| GAP-05 | REST/MCP evidence bundles are unsigned | PCI 11.4.5, 12.5.2 evidence integrity | Add server-side signing-key management (KMS / credential vault) so remote callers receive signed bundles. Today only `hcfg segmentation --sign` signs. |
| GAP-06 | Island mode and fail-close behavior not modeled | 62443-3-3 SR 5.2 RE 2/RE 3 | Model HA fail-open/fail-close settings and ACL default actions under device failure. |
| GAP-07 | Scope-Reduction Optimizer ignores observed utilization | PCI 12.5.2 | Weight candidates with flow logs / `OperationalFactBundle` so a proposed block does not break a live business flow. |
| GAP-08 | Vendor default accounts not checked on in-scope devices | PCI 2.2.2 | Wire default-credential auditors into `in_scope_hardening`. |
| GAP-09 | Management cryptography strength not graded | PCI 2.2.7, 4.2.1 | Evaluate SSH ciphers/KEX, TLS versions, and SNMPv3 auth/priv levels in `in_scope_hardening`. |
| GAP-10 | SL-T not graded against achieved controls | 62443-3-3 SL vectors, 62443-3-2 ZCR 5 | Derive an SL-C estimate per zone from verified controls and flag SL-C < SL-T. |
| GAP-11 | No application-protocol semantics on conduits | 62443-3-3 SR 5.3, PRD-5 | Allow protocol-aware conduit services (for example Modbus read-only function codes, DNP3) and verify them against DPI-capable enforcement points. |

## 5. Capability Index

| Capability | Kind | Description |
|---|---|---|
| `zone_policy` | engine output | Validated JSON zone/conduit policy (`ZoneConduitPolicy`, `schema_version: 1`). |
| `segmentation_proofs` | engine output | Per zone-pair, per family BDD isolation proofs with counterexamples (`segmentation_proofs` question). |
| `pci_scope` | engine output | Three-tier PCI scope for zones, devices, hosts, and security services (`pci_scope` question). |
| `scope_reduction` | engine output | Ranked Scope-Reduction Optimizer candidates (`scope_reduction` question). |
| `segmentation_prune_pack` | engine output | Remediation and rollback that remove permits only reachable through inactive conduits. |
| `evidence_bundle` | engine output | `hier_config.segmentation_evidence/v1` bundle with SHA-256 digests and optional HMAC-SHA256 signature. |
| `compliance_lens` | engine output | `compliance` topology lens plus `ComplianceOverlay` (REST/MCP `views: ["viz"]`). |

The 27 segmentation check IDs (`zone_isolation` through `in_scope_hardening`) are
defined in `crates/hier_config_compliance/src/segmentation/catalog.rs`. Each must appear
in at least one requirement row above.

## 6. Updating This Register

1. When a check is added to the catalog, map it to at least one requirement row. The
   enforcing test fails otherwise.
2. When a gap closes, change the affected rows to `partial` or `satisfied`, list the
   new capabilities, and delete the gap row (or keep it until all affected rows move).
3. When a new standard edition is published, follow the procedure in
   [§1](#1-standards-register). Never add rows for retired editions.
