# Identity-Aware Policy, NAC Modeling, Adversarial Routing & Proof-Based Compliance

Traditional packet-level verification models 5-tuples (`src_ip`, `dst_ip`, `proto`, `src_port`, `dst_port`). Modern enterprise security, however, enforces **identity- and posture-driven policy** across multiple stacked control points—from endpoint firewalls to 802.1X switches, overlay fabrics, and next-generation firewalls. Extending `hier_config`'s symbolic ROBDD / Atomic Predicate engine to carry identity metadata unlocks end-to-end security verification.

---

## 1. Hosts, Identities, Group Tags & NAC Posture as First-Class BDD Variables

*(Tracked as **Wave 4 (`4.8`)** in the [Master Prioritized Backlog](../roadmap/prioritized-master-backlog.md).)*

Extend `HeaderSpace` in `hier_config_dataplane` with an extensible set of **symbolic identity and group-tag dimensions** alongside packet header bits:

| Dimension | Example Values | Source |
|---|---|---|
| **16-Bit Group / Security Tag (`SGT` / `GBP`)** | `10` (Corporate), `20` (PCI/Restricted), `40` (IoT/BMS), `99` (Quarantine) | Cisco TrustSec (`CMD`/`SXP`), Juniper `EVPN-VXLAN GBP`, Juniper Standalone Interface `micro-segmentation` (`gbp-tag`), Aruba AOS-CX `GBP` |
| **Segment / Role Identity (`MSS` / `Role`)** | `segment=camera`, `segment=admin`, `role=contractor-guest` | Arista EOS `MSS-G` (`router segment-security`), Aruba `port-access role`, Mist Switch Policies |
| **User / Directory Identity** | `role=dba`, `role=contractor`, `group=pci-admins` | Palo Alto User-ID, FortiGate FSSO, Identity Provider |
| **Device Role & Posture** | `compliant=true`, `managed=false`, `os=linux` | NAC (Cisco ISE / Aruba ClearPass / Juniper Mist Access Assurance / PacketFence), MDM |
| **NAC Auth Outcome** | `auth_ok`, `mab_fallback`, `critical_auth_vlan`, `guest_vlan` | Switch 802.1X / MAB / Critical-Auth policy |
| **Workload / Micro-Seg Labels** | `app=checkout`, `tier=db`, `env=pci-prod`, `k8s_ns=payments` | Host Agents, Hypervisor DFW, Cilium / K8s, Cloud Tags |

Because these are standard boolean variables inside the same `BddArena` (or Atomic Predicate space), every existing operation—forward reachability, reverse reachability, differential reachability, and set subtraction—automatically becomes **identity- and tag-aware**.

### Tag Propagation vs. Switch-Local Metadata Stripping Across Links

A critical architectural subtlety across vendors is **how (and whether) group tags survive hop-to-hop transit**:

| Tag Propagation Mode | Vendors / Mechanisms | Hop-to-Hop Survival & Verification Rule |
|---|---|---|
| **Inline Wire Encapsulation** | **Juniper / Cisco / Aruba `EVPN-VXLAN GBP`** (16-bit GBP ID in VXLAN header), **Cisco `CMD`** (`EtherType 0x8909` on L2 links) | Tag travels inside the frame/tunnel header across transit switches; stripped (`tag -> None`) if a link lacks `CMD` negotiation or decapsulates VXLAN onto a non-GBP domain. |
| **Out-of-Band Control-Plane Binding** | **Cisco `SXP`** (`TCP/64999` IP-to-SGT bindings), **Mist Cloud Switch Policies** (synchronized IP/MAC-to-`gbp-tag` classifiers) | Tag is not on the wire; receiving device re-derives `src_tag` / `dst_tag` from IP/subnet bindings. Verified by checking binding synchronization across peers (`SXP` session liveness or template parity). |
| **Prefix-Derived Switch ASIC Lookup** | **Arista EOS `MSS-G`** (`router segment-security` + `match-list prefix-ipv4/v6`) | Zero wire-framing changes; each `MSS-G` switch independently maps `(vrf, src_ip)` and `(vrf, dst_ip)` into compressed hardware segment IDs at wire speed. |
| **Switch-Local Packet Metadata Only** | **Juniper Junos Standalone Interface `micro-segmentation` Filter** (`firewall family any|ethernet-switching filter <F> micro-segmentation` + `then gbp-tag <N>`) | **Crucial trap:** `then gbp-tag <N>` stamps *switch-local ASIC metadata*—it is **not** carried in standard `802.1Q` VLAN headers! Intra-switch enforcement works immediately, **but** crossing a plain non-VXLAN `802.1Q` trunk to a neighbor switch strips the port-assigned tag unless the neighbor switch re-classifies by MAC/IP or carries traffic over `VXLAN-GBP`. `hier_config` models this boundary explicitly to catch silent cross-closet policy bypasses! |

### Rich Host Endpoint & Switchport NAC Modeling

Move beyond passive IP-only `hosts/*.json` stubs to first-class **`EndpointProfile` + `SwitchportNacPolicy`** models:

- **Host Network & Supplicant Profile:** Models multi-NIC hosts (wired `802.1X` + Wi-Fi + VPN split-tunnel), local host firewall (`nftables`/`iptables`/Windows Filtering Platform), listening sockets, and supplicant credentials (`EAP-TLS` machine cert vs. `MAB` MAC-only IoT device).
- **Switchport NAC State Machine:** Models Cisco IOS-XE IBNS 2.0, Aruba ClearPass / `port-access`, and Juniper Mist Access Assurance 802.1X port policies—including initial pre-auth ACLs, RADIUS CoA dynamic VLAN assignment, downloadable ACLs (`dACL`), dynamic `SGT` / `gbp-tag` / `user-role` assignment, voice-VLAN bypass, and dead-server `critical-auth` / `inaccessible-authentication-bypass` behavior.

---

## 2. Micro-Segmentation Policy Modeling (Switch Fabric, Intra-Subnet, Hypervisor & Host)

*(Tracked as **Wave 4 (`4.9`)** in the [Master Prioritized Backlog](../roadmap/prioritized-master-backlog.md).)*

Traditional router/firewall models are **blind to east-west intra-subnet and switch-fabric group traffic**: if `host-a` (`10.20.1.11/24`) and `host-b` (`10.20.1.12/24`) sit in the same VLAN/VNI—or in different prefix segments enforced directly in switch silicon—packets forward without ever touching a traditional perimeter firewall ACL. First-class micro-segmentation modeling closes this gap across all vendor switch fabrics, hypervisors, and hosts:

1. **Juniper Junos Dual GBP Micro-Segmentation Models (`EVPN-VXLAN GBP` & Proprietary Standalone Interface `micro-segmentation` Filters):**
   - **Fabric `EVPN-VXLAN GBP`:** Models `forwarding-options evpn-vxlan gbp` / `chassis vxlan-gbp-profile`, carrying 16-bit `gbp-tag` values across VTEPs and evaluating `firewall family ethernet-switching|inet|inet6 filter ... from gbp-src-tag <S> gbp-dst-tag <D>` at ingress or egress VTEPs.
   - **Standalone / Non-VXLAN Interface `micro-segmentation` Filter (Junos OS & Mist Access Assurance):** Models Juniper's newer switch-local tag-ACL architecture where standalone branch/campus switches enforce the **exact same `gbp-tag` namespace without VXLAN**:
     - *Classification Filter:* `firewall family any|ethernet-switching filter <CLASSIFY> micro-segmentation` terms matching ingress `interface`, `source-mac-address`, `source-address`, or `vlan` (plus dynamic 802.1X RADIUS tag attributes) with action `then gbp-tag <ID>`.
     - *Enforcement Filter:* Interface-applied firewall filters matching `from gbp-src-tag <ID>` and `from gbp-dst-tag <ID>` (resolved via local MAC/ARP/host-tag tables) with `then accept | discard`.
     - *Verification Checks:* Audits ingress-vs.-egress `gbp-dst-tag` ASIC lookup restrictions, Mist Switch Policy template consistency, and **plain-802.1Q trunk tag-loss boundaries** between cascaded non-VXLAN switches.
2. **Arista EOS Multi-Domain Segmentation Services (`MSS-G` & `MSS-FW`):**
   - **`MSS-G` (`router segment-security` — Switch-Native Group Enforcement):** Parses and models `match-list prefix-ipv4` / `prefix-ipv6` definitions, per-VRF `router segment-security` -> `vrf <V>` -> `segment <S>` memberships, and inter-segment `policies` (`from segment <A>` -> `segment <B> policy-forward-all | policy-drop-all | policy <ACL>`), catching default-drop gaps on unmapped prefixes, overlapping `match-list` precedence bugs, and hardware segment-ID scale limits.
   - **`MSS-FW` (Dynamic Stateful Firewall Service Insertion):** Models EOS leaf traffic steering/redirection that offloads simple L3/L4 segment drops/permits in switch silicon while dynamically redirecting L4–L7 inter-segment flows through Palo Alto Panorama, Fortinet FortiGate, or Check Point service appliances—verifying redirect next-hop reachability, fail-open/fail-close posture, bidirectional return symmetry (`AsymmetricFirewallDrop`), and alignment between `MSS-FW` redirect rules and the NGFW's `ZonePolicyRule` base.
3. **Cisco TrustSec (`SGACL` / `PVLAN` / `dACL`) & HPE Aruba AOS-CX (`Role` / `UBT`):**
   - Models Cisco `cts role-based permissions` (`SGT × DGT` `SGACL` matrices), Private VLANs (`promiscuous` / `isolated` / `community`), port-isolation, and 802.1X per-port `dACL`s, alongside HPE Aruba AOS-CX `port-access role` role-to-role policies and **User-Based Tunneling (`UBT`)** GRE redirection to Mobility Gateways.
4. **Hypervisor Distributed Firewalls (`DFW`) & Host / Container Agents:**
   - Models VMware NSX / Nutanix Flow vNIC-level stateful rules evaluated on every packet entering or leaving a VM's virtual port (even between two VMs on the same ESXi host and L2 subnet), alongside Illumio / Guardicore / Linux `nftables` / Cilium eBPF / Kubernetes `NetworkPolicy` label-selector policies.
5. **Ring-Fencing & Enforcement-Mode Simulation (`Visibility` → `Enforce`):**
   - Models rules in `visibility_only` (log/alert/monitor) vs. `enforced` (drop/redirect) modes across `MSS-G`, Junos GBP, `SGACL`, and `DFW`.
   - Before flipping a ring-fenced cohort from `visibility_only` to `enforced`, intersects proposed rules against observed flow telemetry (`FlowSet`) and `NetworkAuditSuite` critical paths to prove zero broken application dependencies.

---

## 3. Effective Policy Composition & Layer Disagreement Detection

A packet from an endpoint to an application rarely crosses just one policy point; it traverses a **policy stack**:

```text
EffectivePolicy(flow, identity) =
    HostFirewall (nftables / Windows / eBPF)
  ∩ AccessSwitch (802.1X dACL / VLAN assignment)
  ∩ Campus/DC Fabric (SGT / Junos VXLAN & Interface GBP / Arista MSS / VRF ACL)
  ∩ Perimeter / Segment NGFW (Palo Alto / FortiOS / Junos SRX)
```

- **Reverse Identity Queries:** Answer questions such as *"Which `(user_role, device_posture, SGT)` combinations can reach `198.51.100.0/24:443`?"* by projecting the reachable BDD onto the identity variables (`arena.exists(non_identity_vars)`).
- **Layer Disagreement Surfacing:** Explicitly report where layers contradict one another:
  - *Over-permissive upstream / relied-on downstream:* Fabric permits traffic that only the host firewall drops (fragile defense-in-depth).
  - *Dead / shadowed policy:* NGFW explicitly permits a rule that an upstream switch dACL already blocks (stale rule hygiene).
- **Universal Label-Combination Invariants:** Prove across **all** combinations of IP, port, and identity labels that untrusted cohorts (e.g., third-party vendor/contractor or IoT/HVAC identities) can **never** reach sensitive cardholder or point-of-sale segments—directly preventing classic lateral-movement breach patterns.

---

## 4. Exact Multi-Hop Lateral-Movement & Blast-Radius Graphs

Real attackers pivot across multiple hops (compromising a jump host, management server, or dual-homed appliance before reaching crown-jewel assets):

- **Exact Reachability Graph Construction:** Compute the directed graph $G_{\text{reach}} = (V_{\text{zones/hosts}}, E_{\text{allowed services}})$ using symbolic all-pairs reachability over zones, VRFs, and host cohorts.
- **Multi-Hop Blast Radius:** Given a hypothetical compromised node or identity $u$, compute the exact transitive closure of reachable assets, weighted by hop count and required privilege transitions (e.g., SSH/RDP/WinRM/API ports).
- **Chokepoint Identification:** Rank which single firewall policy or segment boundary cuts the highest number of multi-hop attack paths toward critical assets.

---

## 5. NAC Failure-Mode Modeling

Network Access Control behaves very differently during infrastructure outages than during steady state:

- **RADIUS / Identity Server Outage Simulation:** Automatically flip NAC state to `critical_auth` / `fail_open` across access switches and evaluate what the **critical-auth VLAN** (and any MAB fallback VLAN) can reach across the fabric and firewalls.
- **Invariant Check:** Prove that even when RADIUS is completely unreachable, critical operational endpoints maintain required connectivity while unauthorized/unknown devices remain strictly isolated from sensitive segments.

---

## 6. Accidental Route Advertisement, Adversarial Routing & Control-Plane Security Assertions

Most routing incidents stem from **accidental route advertisements** (fat-fingered redistribution or missing export route-maps) rather than malice, while deliberate attacks exploit the exact same missing guards. Model both accidental and adversarial control-plane scenarios alongside first-class **Control-Plane Security Assertions**:

1. **Resilience to Accidental Route Advertisement ("Fat-Finger" Simulation):**
   - Automatically test *what-if* fault injections on every edge, branch, and partner router:
     - Accidental `redistribute connected` / `redistribute static` / `network 0.0.0.0/0` without a route-map.
     - Accidental advertisement of internal RFC 1918 / `/32` host routes to external eBGP peers, or re-advertising Provider A's full table to Provider B (transit leak).
     - Advertising a more-specific `/24` from a branch router that hijacks traffic away from a data-center `/16` summary.
   - Assert that **aggregation/core inbound prefix-lists, `max-prefix` session caps, AS-path filters, community scrubbers, and RPKI ROV** quarantine the mistake locally without blackholing the rest of the enterprise.
2. **Adversarial Prefix Hijacks & Route Leaks:**
   - **More-Specific Prefix Hijacks + RPKI ROV:** Inject a rogue `/24` covering a legitimate `/22` at an external peer and verify whether **RPKI Route Origin Validation (ROV)** (`Invalid` → drop) and max-length prefix filters protect every edge router.
   - **Compromised Edge / Branch Router Injection:** Model a single compromised branch router originating rogue OSPF LSAs, BGP prefixes, or default routes (`0.0.0.0/0`), proving that hub inbound filters and VRF isolation contain the blast radius to that site alone.
3. **Declarative Control-Plane Security & Behavior Assertions:**
   - **Session Hardening:** Assert that every external/internal BGP, OSPF, IS-IS, LDP, and FHRP session enforces cryptographic authentication (`TCP-AO` / `MD5` verified via `$HC_HMAC$` equality tokens), Generalized TTL Security Mechanism (`ttl-security hops`), and explicit `maximum-prefix` limits.
   - **Bogon, Martian & Anti-Spoofing Guards:** Assert inbound bogon/martian prefix rejection on all external peers and uRPF (`ip verify unicast source reachable-via`) where appropriate.
   - **Control Plane Policing (CoPP) & Management Plane Isolation:** Verify that every router/switch applies a CoPP policy rate-limiting punt traffic (BGP/OSPF/ARP/TTL-expired/ICMP) and binds SSH/NETCONF/gNMI/SNMP strictly to management VRFs and authorized Bastion source ACLs.
   - **Deterministic Routing Behavior Invariants:** Assert route-symmetry where required by stateful firewalls, absence of `ebgp-multihop` without explicit next-hop filtering, iBGP full-mesh / route-reflector cluster completeness, and zero undefined/unused route-maps or prefix-lists.

---

## 7. Continuous Proof-Based Compliance & Attestations

Manual compliance audits rely on point-in-time screenshots and hand-sampled firewall rules:

- **Continuous Snapshot-Bound Evidence:** Bind every compliance assertion (e.g., PCI-DSS Cardholder Data Environment segmentation, `IEC 62443` Purdue zone-and-conduit rules, HIPAA enclave isolation — see the dedicated deep dive in [PCI DSS v4.0.1 & Purdue / `IEC 62443` Segmentation](pci-and-purdue-segmentation.md)) to the immutable **`BLAKE3` snapshot commit hash** and its **Unknowns Ledger** verdict (`Proven` vs. `Conditional`). Every backup commit emits a timestamped, tamper-evident compliance artifact.
- **Cryptographic Attestations (in-toto / SLSA):** Sign verification verdicts alongside the input snapshot Merkle root and engine binary digest so auditors can cryptographically verify that a specific engine version evaluated an unmodified production snapshot.
- **Moonshot — Zero-Knowledge Compliance Proofs:** Compile simplified policy-isolation checks into a verifiable proof circuit (e.g., zkVM / RISC Zero / SP1 executing the Rust evaluator over committed private snapshot blobs), enabling an organization to **prove to an external auditor or partner that segmentation invariants hold** without disclosing raw internal IP addressing, topology diagrams, or vendor configurations.

---

## 8. Additional Enhancements in the Same Spirit

- **Attack-Surface Cardinality Trend Tracking:** Track the exact BDD cardinality of `excess_reachability` (see [Excess Reachability & Policy Synthesis](excess-reachability-and-policy-synthesis.md)) across every commit so security teams get a quantitative *"attack surface delta"* on every PR.
- **Cross-Layer Shadowed Policy Detection:** Generalize single-ACL `filterLineReachability` across the entire multi-hop path to identify firewall rules that are globally unreachable because an upstream router or NGFW already blocks every packet matching them.
