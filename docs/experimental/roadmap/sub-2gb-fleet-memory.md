# Sub-2 GiB Enterprise Fleet Memory Roadmap

While [Scaling to 1,000,000 Devices](million-device-scale.md) designs an out-of-core hot/cold storage engine for hyperscale deployments, most enterprise networks (`2,000–10,000` routers, campus/branch switches, and templated next-generation firewalls) fit **100% in RAM inside a single `< 2.0 GiB` process**.

For the in-memory architecture already shipped today—including **cold `InterfaceConfig` sub-struct thin-boxing** (`Option<Box<SwitchportConfig | Layer3InterfaceConfig | InterfaceSecurityConfig | InterfaceProtocols | TunnelConfig | InterfaceServicesConfig>>` in `crates/hier_config_ir/src/interface.rs`), **`StubRemoteTemplate` + `SharedRibCache` / `SharedFibCache`** for single-tier OSPF/BGP stub leaves (`control_plane.rs`), and **`FleetRoutingSkeleton` + `BoundedLru` / `Weak<Dataplane>`** server guards—see [Memory & Data Structures](../architecture/memory-and-data-structures.md).

Two remaining in-memory optimizations stay on the roadmap to drive `5,000–10,000`-device rich multi-VRF enterprise snapshots even lower:

---

## 1. `SymbolId` / `Arc<str>` Identifier Interning Across `NeutralConfig` Maps

- **Confidence:** **88% (High)**
- **Expected Savings:** **`-120 to -200 MiB`** post-ingest RSS on `5,000–10,000`-device snapshots
- **Target Crates:** `crates/hier_config_ir`, `crates/hier_config_codecs`, `crates/hier_config_topology`, `crates/hier_config_dataplane`
- **Design:**
  - Replace repeated `String` map keys and cross-references (`"GigabitEthernet0/0/0/1"`, `"Ethernet1"`, `"VRF_CORP_PROD"`, `"RM_EBGP_IN"`, ACL/zone names) across `NeutralConfig` (`interfaces`, `vrfs`, `route_policies`, `structure_references`) with interned `Arc<str>` / snapshot-scoped `SymbolId` handles while preserving zero-change JSON serialization.
  - Eliminates millions of duplicate small-string heap allocations across homogeneous switch and branch cohorts and speeds up map lookups during topology synthesis and convergence.

---

## 2. Multi-VRF EVPN & Multi-Tier Pod Equivalence-Class Convergence

- **Confidence:** **78% (Medium-High)**
- **Expected Savings:** **`-180 MiB`** (`2,500` devices) / **`-400 to -700 MiB`** (`5,000+` multi-VRF EVPN devices)
- **Performance Impact:** **`3×–6×` faster convergence** on dense multi-tenant EVPN / distribution-access pods
- **Target Crates:** `crates/hier_config_dataplane`
- **Design:**
  - Extend the shipped single-tier `StubRemoteTemplate` (`try_build_device_stub_template_ribs` in `control_plane.rs`) to multi-VRF EVPN leaf pairs and symmetric campus distribution/access pods sharing identical spine/agg attachment, Route-Target import/export sets, and route-policy hashes.
  - Guarded by **strict equivalence preconditions** (no asymmetric transit forwarding through the leaf, identical upstream policy/metric/tie-break attributes, and no asymmetric link/BGP failures), failing closed to full per-device convergence whenever any precondition is unmet so routing parity remains 100% bit-exact.
