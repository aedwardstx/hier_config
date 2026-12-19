# Topology Branching, Federated IaC Composition & Database Selection

Enterprise networks rarely have a single monolithic "intended config" repository. Instead, live running state (`production`) coexists with multiple **partial Infrastructure-as-Code (IaC)** sources—Ansible roles managing NTP/SNMP/AAA baselines, Terraform modules provisioning cloud/DC BGP peering and security zones, an SD-WAN controller managing WAN overlays, and dozens of concurrent pull requests proposing targeted edits.

This document specifies a **Git-like content-addressed snapshot DAG**, **lineage-aware federated IaC composition** built directly on `hier_config`'s `future()` algorithm, **incremental control-plane invalidation**, and a concrete **database trade-off analysis (Dolt vs. PostgreSQL / SQLite + Merkle Store)**.

---

## 1. Git-Like Content-Addressed Snapshot DAG

Every network state—whether collected from live devices, rendered by an IaC repo, or synthesized for a CI pull request—is modeled as an immutable **Commit** pointing to a content-addressed **Snapshot Tree** of device artifacts:

```text
  [production] (live telemetry / rancid / gNMI collector)
       |
       +-------------------+-----------------------+-----------------------+
       |                   |                       |                       |
       v                   v                       v                       v
 [iac/base-infra]   [iac/dc-fabric-tf]     [iac/sec-fw-policy]    [iac/sdwan-ctrl]
  (NTP/AAA/SNMP)     (Spine/Leaf BGP)       (Zone rules/ACLs)      (WAN overlays)
       \                   |                       |                      /
        \------------------+-----------+-----------+---------------------/
                                       |
                        Federated Lineage Compositor
                         (Ownership Manifests + future())
                                       |
                                       v
                            [intended/composite]
                                   /        \
                     O(1) fork    /          \   O(1) fork
                                 v            v
                 [pr/sec-policy#418]        [pr/dc-fabric#892]
                 (ephemeral CI branch)      (ephemeral CI branch)
```

### Standard Branch Namespaces

| Branch Pattern | Owner / Writer | Semantics |
|----------------|----------------|-----------|
| `production` | Network state collector | Latest polled running configurations (`HConfig` + `NeutralDeviceConfig`) and operational L1/LLDP/BGP session facts across the fleet. |
| `iac/<domain>` | Domain IaC pipeline (`main` branch) | Partial configuration snippets or `NeutralConfig` fragments authored by a specific automation team (e.g., `iac/ansible-baseline`, `iac/terraform-dc`, `iac/sdwan-controller`). |
| `intended/composite` | Compositor service | Deterministic projection of all active `iac/<domain>` branches onto the `production` baseline, verified free of ownership collisions. |
| `pr/<repo>#<id>` | CI/CD runner or MCP agent | Ephemeral copy-on-write fork from `intended/composite` substituting one repo's candidate IaC changes; garbage-collected automatically after PR merge/close. |

Because snapshots are immutable Merkle trees keyed by `BLAKE3` digests, **creating a branch on a 1,000,000-device network is an O(1) pointer insertion** (< 1 ms) that copies zero device blobs. Editing 5 devices in `pr/sec-policy#418` writes 5 new device blobs and shares the remaining 999,995 entries structurally with `intended/composite`.

---

## 2. Explicit Ownership Manifests & Lineage-Aware Composition

A central challenge in federated IaC is **partial configuration composition**: Terraform may manage `router bgp 65001` and `ip access-list extended EDGE_IN` on `dc1-border-01`, while Ansible manages `ntp server 192.0.2.50` and interface descriptions on the same device, and manual emergency changes or unmodeled stanzas exist in `production`.

Naive text concatenation corrupts hierarchical stanzas, while generic JSON/SQL row merges have no awareness of vendor negation (`no ...`, `delete ...`), idempotency (`ip address 192.0.2.1/30` replacing an older address), or sectional overwrite rules.

### Declarative Ownership Manifests

Each `iac/<domain>` branch declares an `ownership.yaml` manifest scoping **which devices** and **which configuration lineages** (matched using `hier_config`'s `MatchRule` semantics) that domain is authorized to own:

```yaml
schema_version: 1
domain: iac/sec-fw-policy
device_selector:
  roles: [edge_firewall, dc_border]
  sites: [dc1, dc2]
owned_lineages:
  - platform: cisco_ios
    mode: authoritative_section   # Replaces entire matched stanza
    match_rules:
      - startswith: "ip access-list extended EDGE_"
      - startswith: "object-group network "
  - platform: fortinet_fortios
    mode: authoritative_section
    match_rules:
      - equals: "config firewall policy"
  - platform: juniper_junos
    mode: managed_subtree         # Projects snippet via HConfig.future()
    match_rules:
      - startswith: "security policies from-zone untrust to-zone dmz"
```

### Three-Step Composition via `HConfig.future()`

For every device $d$ in the snapshot:

1. **Disjointness & Collision Check (Fail Closed)**:
   Before applying any snippet, the compositor evaluates every domain's `owned_lineages` against the union of candidate AST nodes on device $d$. If two domains claim overlapping lineages—for example, both `iac/terraform-dc` and `iac/sec-fw-policy` emit statements under `ip access-list extended EDGE_IN` or assign conflicting addresses (`198.51.100.1/30` vs. `198.51.100.5/30`) on `interface GigabitEthernet0/1`—composition halts immediately with a structured **`OwnershipConflict`** error pinpointing both domains, source commits, and exact command lineages.
2. **Scoped Boundary Validation**:
   If a domain's rendered snippet contains commands outside its declared `owned_lineages` (e.g., `iac/ansible-baseline` accidentally includes a `router bgp` stanza), composition rejects the commit with an `UnauthorizedLineageError`.
3. **Syntax-Aware Projection (`HConfig.future()`)**:
   Starting from $T_0 = \text{production}[d]$:
   - For **`authoritative_section`** lineages, existing matching sections in $T_i$ are pruned and replaced cleanly by the domain's intended section.
   - For **`managed_subtree`** lineages, the domain's partial `HConfig` delta $\Delta_k$ is projected onto $T_i$ via **$T_{i+1} = T_i.\text{future}(\Delta_k)$**, honoring every platform driver rule in `hier_config_core` (idempotent leaf replacement, `negate_with`, `per_line_sub`, `ordering`, and `sectional_overwrite`) while leaving unowned running stanzas intact.

---

## 3. Incremental Control-Plane Invalidation & Three-Way Drift Diffs

### Short-Circuiting FIB Recomputation via `routing_inputs_hash`

Not every configuration change affects Layer-3 routing convergence. Lowering a device's composed `HConfig` into `NeutralDeviceConfig` produces two independent content hashes per device:

- **`routing_inputs_hash = BLAKE3(interfaces_l3, vrfs, vlans, static_routes, ospf, isis, bgp, prefix_lists, route_policies, vrf_leaks, evpn)`**
- **`policy_inputs_hash = BLAKE3(ipv4_acls, ipv6_acls, object_groups, security_zones, zone_policies, nat_rules, pbr_policies, virtual_servers)`**

When a pull request (`pr/sec-policy#418`) modifies only firewall rules or interface ACLs (for example, tightening traffic from `192.0.2.0/24` to `198.51.100.10/32` TCP/443):

1. Every device's `routing_inputs_hash` in `pr/sec-policy#418` matches `intended/composite` bit-for-bit.
2. The dataplane engine **completely skips OSPF/IS-IS/BGP/EVPN RIB & FIB convergence** (0 ms control-plane cost), reusing `intended/composite`'s converged `Arc<RadixFib>` handles directly!
3. Only the modified ACL/zone-policy ROBDDs are recompiled to compute exact `DifferentialReachabilityResult` (`increased_reachability` and `decreased_reachability`).

Even when `routing_inputs_hash` *does* change on a leaf router, localized shard delta tracking (see [Scaling to 1,000,000 Devices](million-device-scale.md)) reconverges only the affected routing shard and any downstream border shards receiving changed `Adj-RIB-Out` advertisements.

### Three-Way Drift & Blast-Radius Comparison Matrix

Maintaining `production`, `intended/composite`, and `pr/<repo>#<id>` in the same DAG unlocks three distinct, high-signal engineering comparisons:

| Diff Pair | Question Answered | Syntax Output (`hier_config_core`) | Semantic Output (`hier_config_dataplane`) |
|-----------|-------------------|------------------------------------|-------------------------------------------|
| **`production` -> `intended/composite`** | *What live configuration drift exists right now?* | Per-device `WorkflowRemediation` commands required to bring drifted live devices into compliance with merged IaC. | Flows currently permitted/dropped in live `production` that violate merged `intended` policy (unauthorized out-of-band edits). |
| **`intended/composite` -> `pr/<repo>#<id>`** | *What is the pure logical intent delta of this PR?* | Clean review diff isolated from noisy live telemetry drift on unrelated devices. | Pure policy/routing delta introduced by the PR author (`DifferentialReachabilityQuestion`, `DifferentialRoutesQuestion`). |
| **`production` -> `pr/<repo>#<id>`** | *What is the true operational blast radius if we deploy this PR today?* | Exact CLI remediation + rollback scripts that will execute against live devices on merge. | Actual packets in the live network whose disposition changes at push time (catching hidden interactions with un-remediated live drift!). |

---

## 4. Storage Engine Trade-Off Analysis: Branch-Native Dolt vs. PostgreSQL / SQLite + Merkle Store

Because our architecture centers on branches, commits, and three-way diffs, an obvious architectural question arises: **Should `hier_config` use a branch-native SQL database like [Dolt](https://github.com/dolthub/dolt) as its primary snapshot and dataplane store, or implement a purpose-built content-addressed Merkle store over SQLite and PostgreSQL (+ S3)?**

### Where Dolt Shines (Upstream Inventory & Relational SoT)

Dolt replaces traditional B-trees with **Prolly Trees** (probabilistic B-trees whose node boundaries are content-addressed rolling hashes), giving SQL tables Git-style `dolt_checkout`, `dolt_commit`, `dolt_diff`, and cell-level three-way merges out of the box.

Dolt is an **excellent fit as an upstream Source of Truth (CMDB / IPAM / Inventory)**—for example, backing NetBox/Nautobot-style relational tables (`devices`, `sites`, `asn_allocations`, `prefix_inventory` such as `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) where:

- Datasets are tens of thousands to low millions of **small, structured relational rows** (< 1 KB/row).
- Human operators want SQL-level audit history (`SELECT * FROM dolt_diff_prefixes`) and branch-per-ticket IPAM reservations before triggering IaC rendering.

When an organization already runs Dolt for inventory, `hier_config` can subscribe to Dolt branch webhooks as one of its upstream `iac/<domain>` inputs.

### Why Dolt Is NOT the Right Primary Dataplane Store at 1,000,000 Devices

Using Dolt to store 1,000,000-device parsed ASTs, `NeutralDeviceConfig` envelopes, converged FIB tries, and compiled ROBDD blobs introduces severe architectural friction across four dimensions:

| Dimension | Dolt (Go Server + MySQL Wire Protocol + Prolly Trees) | PostgreSQL / SQLite + Content-Addressed `BLAKE3` Blobs |
|-----------|-------------------------------------------------------|--------------------------------------------------------|
| **Large Binary Blob Throughput** | Optimized for row/cell diffs. Streaming hundreds of MBs of `rkyv` + `zstd` binary IR/FIB/BDD blobs over the MySQL text/binary wire protocol incurs unnecessary serialization, chunking, and Go GC overhead. | `BYTEA` / S3 presigned range reads (or zero-copy `mmap` / SQLite pages locally) saturate NVMe and 25/100 GbE links with zero SQL cell-diffing overhead on opaque compressed blobs. |
| **Domain Merge Semantics** | Dolt's cell-level SQL merge (`dolt_merge`) knows nothing about Cisco IOS negation (`no ip route`), Junos `set`/`delete` ordering, or `hier_config` `MatchRule` lineage ownership. Two branches editing a text/JSON config column produce an opaque cell conflict. | Merging happens in Rust via `hier_config_core::Tree::future()` and `NeutralDeviceConfig` ownership rules—the *only* layer that understands vendor CLI semantics—and writes immutable content-addressed output blobs. |
| **Operational & Embedded Footprint** | Requires deploying,clustering, backing up, and operating a separate Go MySQL-compatible server; cannot be linked in-process inside a standalone Python wheel (`pip install hier-config`) without an external daemon. | **Identical 4-table SQL schema** runs in-process on **SQLite** (zero-ops CLI, unit tests, laptop notebooks, GitHub Actions runners) and scales horizontally on **PostgreSQL + S3/GCS** that every enterprise platform team already operates. |
| **Branching Cost on Immutable DAG** | Fast (Prolly root pointer), but every write re-indexes Prolly chunk boundaries across SQL columns. | **Strictly O(1)** (`INSERT INTO branches` — single 32-byte `commit_id` row) with persistent Radix/Merkle tree sharing across 1,000,000 `NodeId`s. |

**Recommendation**: Keep `hier_config`'s primary snapshot and dataplane store on a **purpose-built 4-table content-addressed Merkle store backed by SQLite (embedded/local/CI) and PostgreSQL + S3 (enterprise service)**, while supporting Dolt cleanly as an optional *upstream* CMDB/IPAM branch trigger.

---

## 5. Concrete 4-Table Content-Addressed Schema (SQLite & PostgreSQL)

Because all semantic diffing and merging execute in Rust, the relational database only needs **four append-only / CAS tables** (plus S3/filesystem tiering for blobs > 64 KB in enterprise deployments):

```sql
-- 1. Content-addressed immutable binary payloads (rkyv + zstd compressed).
--    Small blobs (< 64 KB) live inline; large FIB/BDD packs optionally Spill to S3 via `external_uri`.
CREATE TABLE blobs (
    blob_hash     BYTEA PRIMARY KEY,          -- 32-byte BLAKE3 digest
    kind          SMALLINT NOT NULL,          -- 1=RawText, 2=NeutralIr, 3=ResidualTree,
                                              -- 4=RadixDirectoryNode, 5=FibShard, 6=BddPack
    uncompressed_bytes INTEGER NOT NULL,
    inline_data   BYTEA,                      -- zstd-compressed payload (NULL if tiered to S3)
    external_uri  TEXT                        -- e.g. s3://hc-blobs/b3/af/... (NULL in SQLite)
);

-- 2. Persistent 256-way Merkle/Radix directory nodes mapping NodeId -> DeviceEntryHashes.
--    Updating 5 devices in a 1,000,000-device tree writes at most 5 * 3 = 15 small directory nodes (~4 KB each)
--    instead of inserting 1,000,000 SQL rows per commit!
CREATE TABLE tree_entries (
    tree_hash           BYTEA NOT NULL,       -- 32-byte BLAKE3 of this Radix node
    slot_idx            SMALLINT NOT NULL,    -- 0..255 radix fanout index
    is_leaf             BOOLEAN NOT NULL,
    child_hash          BYTEA NOT NULL,       -- Sub-tree hash OR DeviceManifest blob_hash
    routing_rollup_hash BYTEA NOT NULL,       -- XOR/BLAKE3 rollup of subtree routing_inputs_hash
    policy_rollup_hash  BYTEA NOT NULL,       -- XOR/BLAKE3 rollup of subtree policy_inputs_hash
    PRIMARY KEY (tree_hash, slot_idx)
);

-- 3. Immutable DAG commits (parent_ids supports 2-parent PR merges and N-parent federated IaC compositions).
CREATE TABLE commits (
    commit_hash   BYTEA PRIMARY KEY,          -- 32-byte BLAKE3(parent_hashes, root_tree_hash, metadata)
    root_tree     BYTEA NOT NULL,             -- Root `tree_hash` in `tree_entries`
    parent_hashes BYTEA NOT NULL,             -- Packed array of 32-byte parent commit hashes
    created_at_ms BIGINT NOT NULL,
    author        TEXT NOT NULL,
    message       TEXT NOT NULL,
    metadata_json TEXT NOT NULL               -- Ownership manifest digests, CI run URL, summary stats
);

-- 4. Mutable named branch refs updated exclusively via atomic Compare-And-Swap (CAS).
CREATE TABLE branches (
    branch_name   TEXT PRIMARY KEY,           -- e.g. 'production', 'intended/composite', 'pr/net#418'
    commit_hash   BYTEA NOT NULL REFERENCES commits(commit_hash),
    updated_at_ms BIGINT NOT NULL,
    expires_at_ms BIGINT                      -- Non-NULL for auto-expiring ephemeral `pr/*` branches
);
```

### Why the Persistent Radix Index (`tree_entries`) Matters at 1M Scale

A naive `commit_devices(commit_hash, node_id, blob_hash)` join table would insert **1,000,000 SQL rows per commit**—100 million rows after just 100 PRs! By organizing the 1,000,000 devices as a 4-level, 256-way **Persistent Merkle Radix Tree** (`root_tree` -> interior nodes -> leaf `DeviceManifest { raw_hash, ir_hash, residual_hash, routing_inputs_hash, policy_inputs_hash }`):

- **O(1) Branch Creation**: Updating or creating `branches` is a single primary-key `INSERT` / `UPDATE ... WHERE commit_hash = $expected_old_hash` (< 0.5 ms in PostgreSQL, < 50 us in SQLite WAL mode).
- **O(k log_256 N) Commit Writes**: Modifying $k = 10$ devices out of $N = 1,000,000$ writes at most $\le 40$ radix nodes (~32 KB total) regardless of fleet size.
- **O(k log_256 N) Sub-Millisecond Tree Diffs**: Finding every device whose routing or security policy changed between *any* two commits (`production` vs. `pr/sec-policy#418`) simply walks `tree_entries` skipping any radix subtree where `routing_rollup_hash` and `policy_rollup_hash` are equal—identifying 5 changed devices among 1,000,000 in **microseconds**.

---

## 6. Lazy External Git & Object-Store Commit Mounting ("Zero-Ingest Queries")

Pushing every historical and feature-branch commit from Git, S3, and NetBox/Dolt into `blobs` eagerly wastes storage and blocks engineers who want to query an arbitrary commit SHA immediately after `git push` (see [Unified API, UI & MCP — Demand-Driven Commit Queries](service-ui-and-mcp.md#9-demand-driven-branch-commit-query-service-working-in-reverse)).

The 4-table schema supports **lazy, pull-on-demand commit mounting** via `blobs.external_uri`:

1. **Tree-Only Shallow Mount (`< 20 ms`):**
   When a query references `git://repo@branch#commit_sha` for the first time, the server fetches only the Git tree manifest (`git ls-tree -r` or `diff-tree` against the nearest already-mounted ancestor commit) and inserts `ExternalBlobRef` rows (`inline_data = NULL`, `external_uri = "git://repo#blob_sha"`) for the $k$ changed files.
2. **Lazy Derived-Blob Materialization:**
   Derived artifacts (`kind = 2` `NeutralIr`, `kind = 3` `ResidualTree`, `kind = 5` `FibShard`, `kind = 6` `BddPack`) are computed **only when a Question's dependency cone touches that device or shard**, and are then memoized in `blobs` keyed by `BLAKE3(raw_blob_bytes, codec_version)`.
3. **Federated Multi-Artifact Pinning in `commits.metadata_json`:**
   A virtual commit mounted from multiple upstream repositories records the exact tuple `{ configs_git_sha, inventory_git_sha, facts_snapshot_id, ownership_manifest_sha }`, guaranteeing deterministic replay and auditability without duplicating upstream Git object packs.
