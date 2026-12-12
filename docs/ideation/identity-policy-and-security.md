# Identity-Aware Policy, NAC Modeling, Adversarial Routing & Proof-Based Compliance

Traditional packet-level verification models 5-tuples (`src_ip`, `dst_ip`, `proto`, `src_port`, `dst_port`). Modern enterprise security, however, enforces **identity- and posture-driven policy** across multiple stacked control points—from endpoint firewalls to 802.1X switches, overlay fabrics, and next-generation firewalls. Extending `hier_config`'s symbolic ROBDD / Atomic Predicate engine to carry identity metadata unlocks end-to-end security verification.

---

## 1. Hosts, Identities & NAC Posture as First-Class BDD Variables

Extend `HeaderSpace` in `hier_config_dataplane` with an extensible set of **symbolic identity dimensions** alongside packet header bits:

| Dimension | Example Values | Source |
|---|---|---|
| **Security Group Tag (SGT)** | `10` (Corporate), `20` (POS/Payment), `40` (IoT/Facilities), `99` (Quarantine) | Cisco TrustSec / VXLAN GBP / Campus Fabric |
| **User / Directory Identity** | `role=dba`, `role=contractor`, `group=pci-admins` | Palo Alto User-ID, FortiGate FSSO, Identity Provider |
| **Device Role & Posture** | `compliant=true`, `managed=false`, `os=linux` | NAC (ISE / ClearPass / PacketFence), MDM |
| **NAC Auth Outcome** | `auth_ok`, `mab_fallback`, `critical_auth_vlan`, `guest_vlan` | Switch 802.1X / MAB / Critical-Auth policy |

Because these are standard boolean variables inside the same `BddArena` (or Atomic Predicate space), every existing operation—forward reachability, reverse reachability, differential reachability, and set subtraction—automatically becomes **identity-aware**.

---

## 2. Effective Policy Composition & Layer Disagreement Detection

A packet from an endpoint to an application rarely crosses just one policy point; it traverses a **policy stack**:

```text
EffectivePolicy(flow, identity) =
    HostFirewall (nftables / Windows / eBPF)
  ∩ AccessSwitch (802.1X dACL / VLAN assignment)
  ∩ Campus/DC Fabric (SGT / VXLAN GBP / VRF ACL)
  ∩ Perimeter / Segment NGFW (Palo Alto / FortiOS / Junos SRX)
```

- **Reverse Identity Queries:** Answer questions such as *"Which `(user_role, device_posture, SGT)` combinations can reach `198.51.100.0/24:443`?"* by projecting the reachable BDD onto the identity variables (`arena.exists(non_identity_vars)`).
- **Layer Disagreement Surfacing:** Explicitly report where layers contradict one another:
  - *Over-permissive upstream / relied-on downstream:* Fabric permits traffic that only the host firewall drops (fragile defense-in-depth).
  - *Dead / shadowed policy:* NGFW explicitly permits a rule that an upstream switch dACL already blocks (stale rule hygiene).
- **Universal Label-Combination Invariants:** Prove across **all** combinations of IP, port, and identity labels that untrusted cohorts (e.g., third-party vendor/contractor or IoT/HVAC identities) can **never** reach sensitive cardholder or point-of-sale segments—directly preventing classic lateral-movement breach patterns.

---

## 3. Exact Multi-Hop Lateral-Movement & Blast-Radius Graphs

Real attackers pivot across multiple hops (compromising a jump host, management server, or dual-homed appliance before reaching crown-jewel assets):

- **Exact Reachability Graph Construction:** Compute the directed graph $G_{\text{reach}} = (V_{\text{zones/hosts}}, E_{\text{allowed services}})$ using symbolic all-pairs reachability over zones, VRFs, and host cohorts.
- **Multi-Hop Blast Radius:** Given a hypothetical compromised node or identity $u$, compute the exact transitive closure of reachable assets, weighted by hop count and required privilege transitions (e.g., SSH/RDP/WinRM/API ports).
- **Chokepoint Identification:** Rank which single firewall policy or segment boundary cuts the highest number of multi-hop attack paths toward critical assets.

---

## 4. NAC Failure-Mode Modeling

Network Access Control behaves very differently during infrastructure outages than during steady state:

- **RADIUS / Identity Server Outage Simulation:** Automatically flip NAC state to `critical_auth` / `fail_open` across access switches and evaluate what the **critical-auth VLAN** (and any MAB fallback VLAN) can reach across the fabric and firewalls.
- **Invariant Check:** Prove that even when RADIUS is completely unreachable, critical operational endpoints maintain required connectivity while unauthorized/unknown devices remain strictly isolated from sensitive segments.

---

## 5. Adversarial & Byzantine Routing Modeling

Beyond accidental misconfiguration, model deliberate control-plane attacks inside the same snapshot DAG:

1. **More-Specific Prefix Hijacks + RPKI ROV:** Inject a rogue `/24` covering a legitimate `/22` at an external peer and verify whether **RPKI Route Origin Validation (ROV)** (`Invalid` → drop) and max-length prefix filters protect every edge router.
2. **Route Leaks:** Simulate a dual-homed branch or customer AS re-advertising routes learned from Provider A to Provider B, verifying valley-free export filters and AS-path prefix-limit guards.
3. **Compromised Edge / Branch Router Injection:** Model a single compromised branch or remote-site router originating rogue OSPF LSAs, BGP prefixes, or default routes (`0.0.0.0/0`), proving that hub/aggregation inbound prefix filters and VRF isolation contain the blast radius to that site alone.

---

## 6. Continuous Proof-Based Compliance & Attestations

Manual compliance audits rely on point-in-time screenshots and hand-sampled firewall rules:

- **Continuous Snapshot-Bound Evidence:** Bind every compliance assertion (e.g., PCI-DSS Cardholder Data Environment segmentation, HIPAA enclave isolation) to the immutable **`BLAKE3` snapshot commit hash** and its **Unknowns Ledger** verdict (`Proven` vs. `Conditional`). Every backup commit emits a timestamped, tamper-evident compliance artifact.
- **Cryptographic Attestations (in-toto / SLSA):** Sign verification verdicts alongside the input snapshot Merkle root and engine binary digest so auditors can cryptographically verify that a specific engine version evaluated an unmodified production snapshot.
- **Moonshot — Zero-Knowledge Compliance Proofs:** Compile simplified policy-isolation checks into a verifiable proof circuit (e.g., zkVM / RISC Zero / SP1 executing the Rust evaluator over committed private snapshot blobs), enabling an organization to **prove to an external auditor or partner that segmentation invariants hold** without disclosing raw internal IP addressing, topology diagrams, or vendor configurations.

---

## 7. Additional Enhancements in the Same Spirit

- **Attack-Surface Cardinality Trend Tracking:** Track the exact BDD cardinality of `excess_reachability` (see [Excess Reachability & Policy Synthesis](excess-reachability-and-policy-synthesis.md)) across every commit so security teams get a quantitative *"attack surface delta"* on every PR.
- **Cross-Layer Shadowed Policy Detection:** Generalize single-ACL `filterLineReachability` across the entire multi-hop path to identify firewall rules that are globally unreachable because an upstream router or NGFW already blocks every packet matching them.
