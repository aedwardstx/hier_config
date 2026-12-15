# The Development Loop, Secret Redaction, Fact Collection, GitOps & Cloud Abstractions

A network verification engine creates the most value when **the product *is* the engineering development loop**—not a disconnected audit dashboard run after designs are already frozen. Engineers should be able to pull sanitized operational facts from a Git repository, explore competing design ideas on lightweight branches, define declarative test strategies, validate against both the symbolic engine and live operational state, and push verified changes with confidence.

---

## 1. The Product Is the Network Development Loop

Treat network engineering with the same tight inner/outer feedback loop as modern software engineering:

```mermaid
flowchart LR
    A["1. Sync Facts (Git + DB)\nRedacted Configs, LLDP,\nARP/MAC, BMP, Link Health"] --> B["2. Explore Ideas\nO(1) Ephemeral Branches\nCompare Candidate Designs"]
    B --> C["3. Define Test Strategy\nNetworkAuditSuite, Recovery\nSLOs, Bandwidth & Sec Gates"]
    C --> D["4. Validate Pre-Change\nSymbolic BDD + Contention +\nBidirectional CLI Round-Trip"]
    D --> E["5. Execute & Re-Validate\nStep-Gated MOP / Upgrade +\nPost-Push Live Oracle Diff"]
    E --> A
```

### Four Stages of the Loop

1. **Explore & Down-Select Competing Designs:**
   - Fork an instant branch from `production` and prototype multiple architectural options (e.g., *Option A: OSPF cost adjustment* vs. *Option B: BGP local-pref policy* vs. *Option C: SD-WAN SLA steering*).
   - Compare candidates side-by-side on objective metrics: **differential blast radius**, **min-cut fault tolerance**, **worst-case failover recovery time**, **post-failure QoS bandwidth headroom**, and **minimal CLI remediation line count**.
2. **Codify Reusable Testing Strategies:**
   - Every project pairs configuration changes with executable assertions in `NetworkAuditSuite`:
     - *Positive reachability & minimum bandwidth* (`A -> Z` TCP/443 reachable with `>= 1 Gbps` under any single-link failure).
     - *Negative segmentation & micro-segmentation* (`IoT/Guest -X-> Payment/DB` across all ports and NAC fallback states).
     - *Control-plane & routing hygiene* (zero accidental transit/route leaks, bounded prefix counts, established BGP/OSPF/IS-IS sessions, zero loops).
     - *Bidirectional CLI fidelity* (`Vendor -> Neutral -> Vendor` produces an empty `WorkflowRemediation` diff).
3. **Multi-Tier Validation Against the Network:**
   - **Tier 1 — Sub-Second Symbolic Pre-Check (Local / PR CI):** Deterministic Rust ROBDD + control-plane convergence (`< 5 s` on 500 devices) catches 95% of logical, ACL, NAT, routing, and capacity regressions immediately in the editor or PR.
   - **Tier 2 — Virtualized NOS Emulation (Containerlab Pre-Merge):** For changes with `Conditional` Unknowns Ledger verdicts or NOS upgrades, spin up the minimal Cone-of-Influence slice in Containerlab and assert live RIB/FIB parity against `hier_config` predictions.
   - **Tier 3 — Live Network Closed-Loop Validation (Maintenance Window):** Diff post-step operational facts (`LLDP`, `ARP`, `BGP Loc-RIB` via BMP, interface error/loss counters) against the twin's predicted post-state before advancing to the next step.

---

## 2. First-Class Secret Awareness & Equality-Preserving Redaction

Ingesting, storing, or committing network configurations to Git requires **unconditional secret redaction at the ingestion boundary**—before any configuration text touches disk, SQLite/PostgreSQL, logs, or LLM context windows.

### A. Vendor-Aware Lexical & Structural Secret Detection

Regex-only scrubbing misses multi-line certificates and over-scrubs benign descriptions. Combine `hier_config_core` lineage matching with platform-specific secret grammars across all supported codecs:

| Secret Category | Example Vendor Stanzas |
|---|---|
| **Local & AAA Credentials** | IOS/EOS `enable secret`, `username ... secret/password`, `tacacs-server key`, `radius-server key`; Junos `encrypted-password` (`$9$`, `$6$`), `secret` |
| **Routing & FHRP Auth** | BGP `neighbor ... password`, OSPF `ip ospf message-digest-key` / `authentication-key`, IS-IS auth, HSRP/VRRP `authentication md5 key-string`, `key chain` |
| **VPN, MACsec & Crypto** | `crypto isakmp key`, `crypto ikev2 keyring` `pre-shared-key`, IPsec PSKs, WireGuard `PrivateKey`/`PresharedKey`, TLS `private-key` PEM blocks, FortiOS `ENC ...`, PAN-OS `<phash>` / API keys |
| **Management & Telemetry** | `snmp-server community`, `snmp-server user ... auth/priv`, RESTCONF/gNMI bearer tokens, webhook URLs with embedded tokens |

### B. Equality-Preserving HMAC Tokenization (`$HC_HMAC$`)

Naive redaction replaces every secret with a static literal like `<REDACTED>`. That breaks verification: if `r1` has `neighbor 10.0.0.2 password foo` and `r2` has `neighbor 10.0.0.1 password bar` (a real mismatch!), replacing both with `<REDACTED>` falsely reports the BGP session as compatible!

Instead, normalize reversible vendor encodings (such as Cisco Type 7 or Junos `$9$` obfuscation where applicable, or raw cleartext during collection) and replace each secret with a **keyed cryptographic token**:

```text
Token = "$HC_HMAC$" + hex(BLAKE3_keyed(fleet_redaction_key, canonical_secret))[0..16]
```

- **Zero Plaintext Exposure:** Irreversible without the out-of-band `fleet_redaction_key` stored in the enterprise secret vault.
- **Exact Compatibility Verification:** `bgpSessionCompatibility`, `ospfSessionCompatibility`, `ipsecSessionStatus`, and VRRP/HSRP auth checks still catch mismatched pre-shared keys with 100% accuracy because identical secrets produce identical `$HC_HMAC$` tokens and mismatched secrets produce distinct tokens.
- **Stable Git Diffs:** Unchanged passwords produce the exact same token across backups, eliminating noisy diffs on re-encrypted `$7$`/`$9$` salts.
- **Pre-Commit Attestation:** Stamp every redacted bundle with `redaction_policy_version` and refuse `git push` or snapshot import if raw secret patterns remain.

---

## 3. Inventory, Config Pulling & Backup Pipeline Integration

Should this platform own device inventory and config polling directly, or delegate to existing systems? The cleanest architecture **separates Source-of-Truth Inventory and Scheduled Fleet Polling from the Verification Core**, while offering a thin, optional collector adapter:

| Responsibility | Recommended Ownership | Why |
|---|---|---|
| **Device Inventory & Metadata** (`site`, `role`, `platform`, `mgmt_ip`, `srlg`) | **Pluggable Inventory Adapter** (reads NetBox / Nautobot / Git YAML / CSV) | Avoids rebuilding a full DCIM UI while letting small deployments run from a single `inventory.yaml` in Git. |
| **Scheduled Fleet-Wide Config Backups** | **Existing Automated Backup Pipeline** *(primary)* **or** optional lightweight `hier-config collect` CLI *(for standalone/lab use)* | Existing enterprise backup systems already manage jump hosts, TACACS rotation, and retry scheduling; having them focus on reliable config + fact capture and pipe outputs through `hier-config redact` feeds testing cleanly without duplicating credential plumbing. |
| **Redaction, Normalization & Fact Bundling** | **Owned by `hier_config`** (`hier_config_codecs` + CLI/SDK) | Guarantees every backup is redacted with `$HC_HMAC$`, parsed losslessly, stamped with `BLAKE3` hashes, and checked against `NetworkAuditSuite` on arrival. |

---

## 4. Multi-Source Operational Fact Collection (`LLDP`, `ARP`, `MAC`, `BMP`, Health)

Configuration files declare *intent on the box*; operational facts record *ground truth on the wire*. Define a canonical, vendor-neutral **`SnapshotFactBundle`** ingested alongside `configs/`:

1. **Physical & L2 Discovery Facts (`LLDP` / `CDP`, `MAC`, `ARP` / `ND`):**
   - `lldp_neighbors.json`: Ground-truth `Layer1Topology` (`local_node`, `local_iface`, `remote_node`, `remote_iface`), automatically flagging cabling drift against intended design and resolving ambiguous `/30` or unnumbered L2/L3 links.
   - `mac_table.json` + `arp_nd_table.json`: Exact `(ip, mac, vlan, switch, port)` bindings so host-to-host reachability queries can target real endpoints by IP, MAC, or hostname without manual host JSON authoring.
2. **Operational BMP Feeds (`Adj-RIB-In` & `Loc-RIB`):**
   - Ingest **BGP Monitoring Protocol (RFC 7854 / RFC 9069)** streams from edge/core routers (via OpenBMP / pmacct / GoBMP JSON or MRT dumps).
   - **Provider & External Network Modeling:** Populate external ISP/carrier/cloud peer advertisements (`Adj-RIB-In`) directly from live BMP instead of hand-crafted `bgp_announcements.json` mocks—accurately modeling real AS-paths, communities, MEDs, and more-specifics advertised by upstream providers.
   - **Continuous Control-Plane Oracle:** Diff modeled `Loc-RIB` against BMP `Loc-RIB` to surface vendor tie-breaker discrepancies or live route drift immediately.
3. **Live Interface & Stability Telemetry (Maintenance Awareness):**
   - `interface_state.json`: Admin/oper status, negotiated speed (`1G` vs `10G` downgrade), input/CRC error rates, packet loss %, optical Rx/Tx dBm, and **recent flap/stability counters** (`last_flapped_seconds_ago`, `flap_count_24h`, BGP/OSPF session uptime).

---

## 5. Pushing & Pulling Facts To and From a Git Repository

Git is the universal developer interface for code review, CI triggers, blame, and offline reproduction. Support native **`hier-config facts pull` / `hier-config facts push`** against a Git-backed **Network Fact Repository**:

```text
network-facts-repo/
├── .hier-manifest.json          # Schema version, BLAKE3 Merkle root, redaction proof
├── inventory/
│   ├── devices.yaml             # Hostname, platform, site, role, SRLG tags
│   └── cloud_accounts.yaml      # AWS/Azure/GCP account & region metadata
├── configs/                     # Redacted ($HC_HMAC$) canonical vendor configs
│   ├── core-spine-01.cfg
│   └── edge-fw-01.cfg
├── facts/
│   ├── lldp/                    # Stable L1 neighbor tables (sorted JSON)
│   ├── endpoints/               # Consolidated ARP/ND + MAC + NAC posture snapshots
│   └── bmp_rib_checkpoints/     # Periodic external peer Adj-RIB-In baselines
└── audits/
    ├── connectivity.yaml        # Declarative NetworkAuditSuite invariants
    └── recovery_slos.yaml       # Max failure-detection & convergence time policies
```

### Key Design Rules for Git-Backed Facts
- **Canonical, Noise-Free Serialization:** Sort keys, strip uptime/timestamp banner lines (`! Last configuration change at ...`, NTP clock drift comments), and quantize or exclude rapidly ticking packet counters from Git commits so `git diff` only shows **meaningful topological, config, or endpoint changes**.
- **Tiered Git + Database Offload:** Store canonical configs, L1/endpoint checkpoints, and audit suites in Git while offloading high-frequency telemetry (continuous BMP churn, 1-minute loss/utilization time series, and pre-compiled Parquet FIBs/hot-cold snapshot blobs; see [Million-Device Scale](../architecture/million-device-scale.md) and [Branching & Storage](../architecture/branching-and-storage.md)) to SQLite/PostgreSQL + object storage keyed by the Git commit SHA. A developer running `facts pull --cone site-042` hydrates only the relevant slice into RAM in milliseconds.
- **Hard Pre-Push Secret Gate:** `facts push` runs the secret scanner + `$HC_HMAC$` verifier over every staged file and aborts if any raw credential or private key is detected.

---

## 6. Higher-Level Cloud & Hybrid Network Abstractions

Raw cloud provider JSON dumps (`67` AWS resource types in `hier_config_cloud`, `21` Azure types, GCP/OCI equivalents) are verbose and provider-idiomatic. Expose a **Provider-Neutral Cloud Network Abstraction (`CloudFabric`)** above `NeutralConfig`:

| Neutral Cloud Construct | AWS Mapping | Azure Mapping | GCP / Hybrid Mapping |
|---|---|---|---|
| **`CloudNetwork` (`cidr_blocks`, `region`)** | `VPC` | `VirtualNetwork (VNet)` | `VPC Network` |
| **`CloudSubnet` (`cidr`, `zone`, `route_table`)** | `Subnet` + `RouteTable` | `Subnet` + `UDR` | `Subnetwork` + `Routes` |
| **`TransitRouter` (`vrf/domain`, `route_propagation`)** | `TransitGateway (TGW)` + TGW Route Tables | `Virtual WAN Hub` | `Network Connectivity Center` / `Cloud Router` |
| **`HybridAttachment` (`bgp_peers`, `ipsec/dx`, `bw_bps`)** | `DirectConnect` / `Site-to-Site VPN` | `ExpressRoute` / `VPN Gateway` | `Cloud Interconnect` / `HA VPN` |
| **`TagSecurityPolicy` (stateful, identity/tag-scoped)** | `SecurityGroup` (SG-to-SG references) | `NSG` + `ApplicationSecurityGroup` | `VPC Firewall` (service-account / tag targets) |
| **`StatelessBoundaryFilter`** | `NetworkACL (NACL)` | — | Hierarchical Firewall Policy |
| **`PrivateServiceEndpoint` / `CloudLB`** | `PrivateLink` / `ALB` / `NLB` / `GWLB` | `Private Endpoint` / `Azure LB` | `Private Service Connect` / `Cloud Load Balancing` |

### Why This Abstraction Matters
1. **Design Before Terraform:** Architects can sketch and verify a multi-cloud + on-prem transit topology using 6 clean neutral constructs in `CloudFabric`, prove reachability/segmentation/bandwidth invariants, and compile down to Terraform/OpenTofu modules.
2. **SG-to-SG & Tag-Based Symbolic Resolution:** Cloud security groups reference *other security group IDs* or *workload tags* rather than static CIDRs; lowering `TagSecurityPolicy` into symbolic identity BDD variables (shared with on-prem SGT/NAC variables!) enables seamless **end-to-end on-prem-to-cloud identity reachability**.
