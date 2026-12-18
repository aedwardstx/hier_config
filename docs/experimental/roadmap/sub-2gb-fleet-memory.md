# Sub-2 GiB Enterprise Fleet Memory Roadmap

While [Scaling to 1,000,000 Devices](million-device-scale.md) designs an out-of-core hot/cold storage engine for hyperscale deployments, most enterprise networks (`2,000–10,000` routers, campus/branch switches, and templated next-generation firewalls) fit **100% in RAM inside a single `< 2.0 GiB` process**.

For the memory architecture already shipped today (`LoweringMode::ActiveOnly`, `FleetPolicyStore` + `CatalogMap` + `SharedStrSet`, compact `VlanSet`, zero-rules `ResidualConfig::empty_for_platform`, `StructureRef` compaction, CSR `Layer2Topology`, bounded-channel ingest + `mimalloc` purge, `RouteArena`, `SharedRibCache`, `SharedFibCache`, lazy per-VRF FIBs, and prefix-independent BGP policy memoization), see [Memory & Data Structures](../architecture/memory-and-data-structures.md).

Two remaining in-memory optimizations stay on the roadmap:

---

## 1. Cold `NeutralInterface` Boxing (`Option<Box<InterfaceRoutingAndServices>>`)

- **Confidence:** **85% (High)**
- **Expected Savings:** **`-150 to -250 MiB`** post-ingest RSS on switch-heavy fleets (`5,000+` devices)
- **Target Crates:** `crates/hier_config_ir`, `crates/hier_config_codecs`, `crates/hier_config_topology`, `crates/hier_config_dataplane`
- **Design:**
  - Move rare L3/overlay/NAC/FHRP/STP/PBR/NAT sub-fields on `NeutralInterface` behind a single `Option<Box<InterfaceRoutingAndServices>>` (flattened in serde so JSON wire format stays unchanged).
  - Pure L2 access switchports (`~80%+` of enterprise ports) shrink from several hundred bytes inline down to **`~96 bytes`**.

---

## 2. Spine/Pod Equivalence-Class OSPF & BGP Convergence (Stub/Leaf Template Fan-Out)

- **Confidence:** **75% (Medium-High)**
- **Expected Savings:** **`-180 MiB`** (`2,500` devices) / **`-750 to -850 MiB`** (`5,000` devices)
- **Performance Impact:** **`4×–8×` faster convergence** at `5,000+` devices on uniform stub/leaf fabrics
- **Target Crates:** `crates/hier_config_dataplane`
- **Design:**
  - Partition structurally equivalent stub/leaf routers sharing an identical spine/pod upstream attachment and routing policy profile into equivalence classes, converge one canonical template representative per class, and fan out per-device local Connected/static deltas.
  - Guarded by **strict stub-equivalence preconditions** (no transit forwarding through the leaf, identical upstream policy/metric/tie-break attributes, and no asymmetric link failures), failing closed to full per-device convergence whenever any precondition is unmet so routing parity remains 100% bit-exact.
