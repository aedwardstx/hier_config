# Management-Plane IR, Vendor Extensions, and Cross-Vendor Translation — Planning Doc

## Status

- **State:** Proposed
- **Owner:** Network Automation / `hier_config` maintainers
- **Last updated:** 2026-12-18
- **Workflow:** proactive
- **Jira:** skipped (side-thread design plan; link on execution kickoff)
- **Related:** `crates/hier_config_ir/src/schema.rs`, `crates/hier_config_ir/src/residual.rs`, `crates/hier_config_codecs/src/lib.rs`, [Vendor-Neutral Configs](../../experimental/vendor-neutral-configs.md)

On ship, route durable architecture and user guides into `docs/experimental/architecture/` and `docs/experimental/vendor-neutral-configs.md`, then archive this plan to `docs/plans/archived/`.

## Problem Statement

`hier_config`'s vendor-neutral IR (`NeutralConfig` in `crates/hier_config_ir/src/schema.rs`) currently models ~60–70% of a typical production network configuration—concentrating on interfaces, VLANs/STP, ACLs/firewalls, NAT/PBR, overlays, and routing protocols (`OSPF`, `IS-IS`, `BGP`, `EIGRP`, `RIP`, `MPLS`, `SRv6`). Apart from five standalone fields (`dns_servers`, `ntp_servers`, `aaa_servers`, `aaa_login_lists`, and `snmp_communities`), the remaining 30–40% of a device configuration—covering management-plane services (`SSH`, `VTY`, `syslog`, `SNMPv3`, `TACACS+`/`RADIUS` accounting, `NetFlow`/`sFlow`, `gNMI`/`NETCONF`, banners, `CoPP`) and hardware/OS-specific directives (`TCAM` profiles, transceiver breakouts, daemons, event scripts)—falls through into `ResidualConfig` (`crates/hier_config_ir/src/residual.rs`) as raw vendor CLI trees.

Leaving 30–40% of configurations in raw `ResidualConfig` creates three concrete limitations:

1. **Blocked cross-vendor translation (`Platform A -> Platform B`):** `render_tree(..., RenderMode::Strict)` fails closed whenever `ResidualConfig` is non-empty, making full-box migration between platforms impossible without manually stripping management and platform stanzas.
2. **Opaque management & platform compliance:** Questions and `NetworkAuditSuite` checks cannot query `SNMPv3` auth/priv posture, `SSH` cipher/ACL hardening, `syslog`/`NTP` VRF & source-interface consistency, streaming telemetry posture, or `TCAM` profile drift across a cohort (`SiteSymmetryQuestion`) without brittle per-vendor regexes.
3. **Noisy epistemic unknown ledgers:** `FleetUnknownsSummaryQuestion` (`crates/hier_config_questions/src/unknowns.rs`) must wade through ratusan benign management lines to isolate genuinely unknown syntax.

All changes must preserve zero edits to `crates/hier_config_core`, keep hot dataplane struct size budgets unchanged (`scale_regression::compact_ir_and_dataplane_struct_size_budgets`), keep non-management `LazySnapshot` traceroute/reachability hydration free of management-parsing overhead, and support **all 14 built-in `Platform` variants in lockstep**.

## Goals & Non-Goals

- **Goals:**
  - Raise modeled configuration line coverage (`Ring 1` vendor-neutral + `Ring 2` typed vendor extensions) from ~60–70% to **>= 95%** across full-box production configurations on all 14 built-in `Platform` variants (`ARISTA_EOS`, `ARUBA_AOSCX`, `CISCO_IOS`, `CISCO_NXOS`, `CISCO_XR`, `FORTINET_FORTIOS`, `GENERIC`, `HP_COMWARE5`, `HP_PROCURVE`, `HUAWEI_VRP`, `JUNIPER_JUNOS`, `NOKIA_SRL`, `RUCKUS_FASTIRON`, `VYOS`), shrinking `ResidualConfig` (`Ring 3`) to **< 5%** (and **< 1%** on curated golden configs).
  - Add zero memory or runtime regression to forwarding-only dataplane builds: `Option<Arc<ManagementConfig>>` (content-addressed across identical devices in `FleetPolicyStore`) and `Option<Box<VendorExtension>>` add at most `16 B` to `NeutralConfig` (`0 B` to `NeutralInterface` and route/FIB entries) and are skipped under a fast `LoweringMode::ForwardingOnly` path.
  - Enable deterministic **`Platform A -> Platform B` full-box translation** via `MigrationSpec` (interface/VRF port mapping + Ring 2 disposition) paired with closed-loop verification (`DifferentialReachabilityQuestion`, Minesweeper `CompareRoutePoliciesQuestion`, and management-posture parity checks).
  - Expose first-class verification questions (`ManagementPostureQuestion`, `TelemetryAndFlowQuestion`, `VendorExtensionsQuestion`) across Rust `Network.hygiene`, PyO3 `LazySnapshot`, Python `hier_config.experimental`, and `schema_version: 1` declarative JSON scenarios.
- **Non-Goals:**
  - Modifying `crates/hier_config_core` (`Tree`, `Arena`, `DriverRules`, or remediation engine).
  - Synthesizing hardware-specific ASIC `TCAM` bank allocations or translating arbitrary Turing-complete on-box scripts (`Cisco EEM` Tcl/Python, `Junos SLAX`, `EOS event-handler bash`) automatically between vendors—those must surface in `TranslationReport::manual_review` (and fail closed in `RenderMode::Strict`).
  - Live device polling (`SSH`/`NETCONF`/`gNMI` transport clients); `hier_config` remains an offline configuration and state-artifact analyzer.

## Empirical Corpus Baseline

An audit of the repository's **566 committed fixture/scenario files** (`testdata/`, `tests/integration/fixtures/`, `examples/`) and **627 cached upstream configs** (`.cache/batfish-corpus/`) shows:

| Domain | Committed Files | `.cache/batfish-corpus` | Corpus Action |
|---|---:|---:|---|
| `SSH` / `VTY` / Console | 57 | 95 | Sufficient for Milestone A |
| `Syslog` / Logging | 34 | 115 | Sufficient for Milestone A |
| `AAA` / `TACACS+` / `RADIUS` | 46 | 96 | Sufficient for Milestone A |
| `NTP` | 66 | 42 | Sufficient for Milestone A |
| `CoPP` / Control-Plane | 22 | 75 | Sufficient for Milestone A |
| `DNS` / Domain | 11 | 82 | Sufficient for Milestone A |
| `SNMP` *(mostly v1/v2c)* | 43 | 21 | Add `SNMPv3` USM samples in Milestone B |
| Streaming Telemetry / `gNMI` / `NETCONF` | 17 | 2 | Add golden full-box configs in Milestone B |
| `NetFlow` / `IPFIX` / `sFlow` | 9 | 5 | Add golden full-box configs in Milestone B |
| Multi-line Banners | 1 | 4 | Add delimiter edge-case fixtures in Milestone B |
| Ring 2 Hardware / Platform Stanzas | 4 | 2 | Add 14-platform golden full-box configs in Milestone C |

## Options Considered

### Option A — Three-Ring IR (`ManagementConfig` + Typed `VendorExtension` + `ResidualConfig`) with `Arc` Deduplication

- **Sketch:** Keep `NeutralConfig` as the single device envelope, consolidate all portable management domains into `pub management: Option<Arc<ManagementConfig>>` (interned in `FleetPolicyStore` so 1,000 devices sharing a site management template share one allocation), model non-portable hardware/OS stanzas in `pub vendor_ext: Option<Box<VendorExtension>>` (`enum VendorExtension` with per-platform typed structs), and reserve `ResidualConfig` strictly for unmodeled syntax. Add `LoweringMode::ForwardingOnly` so pure forwarding queries skip management lowering.
- **Pros/cons:** Preserves one unified `NeutralDeviceConfig` pipeline for lossless round-trips, `SiteSymmetryQuestion`, secret redaction, and `Platform A -> Platform B` translation; requires implementing codecs across all 14 platforms in disciplined slices.
- **Cost/risk:** Medium implementation effort; low architectural risk because existing codecs already track `ConsumedNodes` bitsets node-by-node.

### Option B — Separate Parallel `ManagementDeviceConfig` Pipeline Outside `NeutralDeviceConfig`

- **Sketch:** Leave `NeutralDeviceConfig` untouched for forwarding and build a second parser/emitter pass over `ResidualConfig` producing a standalone `ManagementDeviceConfig`.
- **Pros/cons:** Zero touch to `NeutralConfig`, **but** breaks cross-domain referential integrity (`undefinedReferences` / `unusedStructures` cannot validate ACLs, VRFs, or `Loopback`/`Management` source-interfaces shared between forwarding and `NTP`/`syslog`/`SSH`/`SNMP`) and forces two disconnected pipelines during `Platform A -> Platform B` interface renaming.
- **Cost/risk:** Medium initial cost, high long-term maintenance and bug risk from split structure/reference graphs.

### Option C — Do Nothing (Keep Management & Platform Stanzas in `ResidualConfig`)

- **Sketch:** Continue preserving management and vendor-specific lines as raw `Tree` nodes inside `ResidualConfig`.
- **Pros/cons:** Zero engineering cost, **but** permanently blocks `Platform A -> Platform B` full-box translation under `RenderMode::Strict`, prevents vendor-neutral management security/compliance queries, and leaves 30–40% of real configs unverified.

### Recommendation

Adopt **Option A (Three-Ring IR)**. Shared VRF, interface, ACL, and `SecretValue` references between forwarding and management planes (`ntp source Loopback0`, `ip ssh access-class MGMT_IN vrf MGMT`, `snmp-server community ... RO SNMP_ACL`) make a single unified structure-reference graph essential, especially when rewriting interface and VRF names during `Platform A -> Platform B` migration. Boxing + `Arc` interning + `LoweringMode::ForwardingOnly` keeps forwarding-path memory and CPU cost at zero.

## Proposed Solution

### 1. Three-Ring Model in `hier_config_ir`

1. **Ring 1b — `ManagementConfig` (`crates/hier_config_ir/src/management.rs`):**
   - `SystemIdentityConfig`: `domain_name`, `domain_search: Vec<String>`, `timezone`, `login_banner: Option<String>`, `motd_banner: Option<String>`.
   - `TimeAndNamingConfig`: `ntp_servers: Vec<NtpServer>` (`address`, `vrf`, `source_iface`, `prefer`, `key_id`), `ntp_keys: BTreeMap<u32, SecretValue>`, `dns_servers: Vec<DnsServer>` (`address`, `vrf`, `source_iface`).
   - `AaaManagementConfig`: `server_groups: BTreeMap<String, AaaServerGroup>` (`protocol: TacacsPlus | Radius | Ldap`, `vrf`, `source_iface`, `servers`), `login_lists: Vec<AaaLoginMethodList>`, `authorization_lists: Vec<AaaMethodList>`, `accounting_lists: Vec<AaaMethodList>`, `local_users: BTreeMap<String, LocalUser>` (`role`, `privilege`, `secret: Option<SecretValue>`, `ssh_keys: Vec<String>`).
   - `AccessServicesConfig`: `ssh: Option<SshServiceConfig>` (`version`, `vrf`, `source_iface`, `acl_ipv4`, `acl_ipv6`, `ciphers`, `macs`, `kex`, `idle_timeout_secs`), `vty_lines: Vec<LineAccessConfig>`, `console: Option<LineAccessConfig>`, `apis: Vec<ManagementApiConfig>` (`kind: Netconf | Restconf | Gnmi | Http | Https`, `port`, `vrf`, `tls_profile`, `acl`).
   - `ObservabilityConfig`: `syslog_hosts: Vec<SyslogTarget>` (`host`, `vrf`, `transport`, `port`, `facility`, `min_severity`, `source_iface`), `syslog_buffer_bytes: Option<u32>`, `snmp: SnmpConfig` (`communities: Vec<SnmpCommunity>`, `v3_views`, `v3_groups`, `v3_users` with `SecretValue` auth/priv, `trap_hosts`, `source_iface`, `contact`, `location`), `flow_exporters: Vec<FlowExporterConfig>` (`NetFlowV9 | Ipfix | Sflow`), `telemetry_subscriptions: Vec<TelemetrySubscription>`.
   - `ControlPlanePolicingConfig`: `service_policy_in: Option<String>`, `service_policy_out: Option<String>`, `host_protect_acl_v4: Option<String>`, `host_protect_acl_v6: Option<String>`.
   - **Compatibility:** Consolidate `dns_servers`, `ntp_servers`, `aaa_servers`, `aaa_login_lists`, and `snmp_communities` into `ManagementConfig` while retaining thin delegating helper methods on `NeutralConfig` so existing Rust/Python callers continue working unchanged.

2. **Ring 2 — `VendorExtension` (`crates/hier_config_ir/src/vendor_ext.rs`):**
   - `pub enum VendorExtension` with typed variants covering all 14 built-in `Platform` families (`AristaEos`, `ArubaAoscx`, `CiscoIos`, `CiscoNxos`, `CiscoXr`, `FortinetFortios`, `Generic`, `HpComware5`, `HpProcurve`, `HuaweiVrp`, `JuniperJunos`, `NokiaSrl`, `RuckusFastiron`, `Vyos`).
   - Captures ASIC/hardware profiles (`tcam_profile`, `jumbomtu`, `port_breakouts`), OS daemons/agents (`TerminAttr`, `grpc`, `event_handlers`), and platform boot/feature toggles (`nxos_features`, `ios_service_flags`).
   - Exposes vendor-neutral capability projections (`fn telemetry_agent_postures(&self) -> Vec<TelemetryAgentPosture>`) plus deterministic key-value flattening (`fn flatten_entries(&self) -> Vec<VendorExtRow>`) for cohort symmetry and compliance queries.

3. **Demand-Driven `LoweringMode` (`crates/hier_config_ir/src/schema.rs`):**
   - Extend `LoweringMode` (`Full`, `ActiveOnly`, `ForwardingOnly`): `LazySnapshot` Tier 1/2/3 forwarding queries (`traceroute`, `reachability`, `routes`, `bgp_rib`) use `ForwardingOnly` when management/hygiene tables are not requested, skipping management/extension lowering completely.

4. **Cross-Vendor Translation Engine (`crates/hier_config_codecs/src/translate.rs`):**
   - `MigrationSpec { target_platform: Platform, interface_map: BTreeMap<String, String>, vrf_map: BTreeMap<String, String>, default_iface_naming: Option<InterfaceNamingPolicy> }`.
   - `translate_device(source: &NeutralDeviceConfig, spec: &MigrationSpec, mode: RenderMode) -> Result<TranslatedDevice, TranslationError>`:
     1. Rewrites all canonical interface and VRF identifiers across Ring 1 (`interfaces`, `vrfs`, ACL bindings, routing processes, `BgpNeighbor.update_source`, and `ManagementConfig` `source_iface`/`vrf` fields).
     2. Evaluates Ring 2 `VendorExtension` items through cross-vendor adapters (`MappedEquivalent`, `SafeTargetDefaultDrop`, `ManualHardwareReview`) and checks Ring 3 `ResidualConfig`.
     3. Fails closed in `RenderMode::Strict` if any `ManualHardwareReview` or non-empty `ResidualConfig` remains; in `RenderMode::Audit`, renders `target_platform` CLI alongside a structured `TranslationReport`.
     4. Optional `verify_translation_equivalence()` helper re-lowers the emitted `Platform B` CLI and runs `DifferentialReachabilityQuestion` + `CompareRoutePoliciesQuestion` + `ManagementPostureQuestion` diffing against `Platform A`.

## Visual Overview

```mermaid
flowchart LR
    CLI_A["Platform A Raw CLI\n(All 14 Platforms)"] -->|"lower_tree()"| NDC["NeutralDeviceConfig"]
    subgraph NDC["Three-Ring Device IR"]
        R1A["Ring 1a: NeutralConfig\nForwarding / Routing / Security"]
        R1B["Ring 1b: Arc&lt;ManagementConfig&gt;\nNTP, DNS, AAA, SSH, Syslog, SNMPv3, Flow, gNMI, CoPP"]
        R2["Ring 2: Box&lt;VendorExtension&gt;\nTyped ASIC/TCAM/Daemon/Feature Structs"]
        R3["Ring 3: ResidualConfig\n&lt; 1-5% Unmodeled Syntax"]
    end
    NDC -->|"MigrationSpec\n(PortMap + VRF Map)"| TX["translate_device()"]
    TX -->|"Strict: fail on manual/residual\nAudit: TranslationReport"| CLI_B["Platform B Emitted CLI"]
    CLI_B -->|"Re-ingest & Prove"| VERIFY["Closed-Loop Proof\nDiffReachability + Minesweeper + MgmtPosture"]
```

## Phased Implementation Plan

### Milestone A — Three-Ring IR Foundation & Core Management Across All 14 Platforms

- **Exit check:** `cargo test --locked -p hier_config_ir -p hier_config_codecs && cargo clippy --locked -p hier_config_ir -p hier_config_codecs --lib -- -D warnings`

#### Phase 1 — `ManagementConfig`, `VendorExtension` & `LoweringMode::ForwardingOnly` in `hier_config_ir` (M)

- **Scope:** Define Ring 1b `ManagementConfig` and Ring 2 `VendorExtension` types, consolidate the 5 existing management fields on `NeutralConfig` behind thin delegating accessors, add `FleetPolicyStore` `Arc<ManagementConfig>` interning, and add `LoweringMode::ForwardingOnly`.
- **Target files:** `crates/hier_config_ir/src/management.rs`, `crates/hier_config_ir/src/vendor_ext.rs`, `crates/hier_config_ir/src/schema.rs`
- **Actions:** Create immutable serde-compatible IR structs using `SecretValue` for all keys/passwords/hashes; wire `management: Option<Arc<ManagementConfig>>` and `vendor_ext: Option<Box<VendorExtension>>` onto `NeutralConfig`; verify struct size budgets remain within bounds.
- **Acceptance criteria:** Unit tests for JSON round-trip, secret redaction (`include_secrets=false`), `Arc` deduplication equality, and `scale_regression::compact_ir_and_dataplane_struct_size_budgets` passing via `cargo test --locked -p hier_config_ir -p hier_config_questions -- scale_regression`.
- **Feature flag:** none
- **Risks & mitigations:** Breaking existing callers reading `model.ntp_servers` / `model.snmp_communities` — retain delegating methods and serde migration shims during v4 preview.

#### Phase 2 — Core Management Lowering & Lossless Emission: Cisco, Arista & Juniper Family (M)

- **Scope:** Lower and losslessly emit core management domains (`NTP`, `DNS`, `AAA`/`TACACS+`/`RADIUS`, `local_users`, `SSH`/`VTY`/`console`, `syslog`, `SNMPv2c`, `CoPP`) for `CISCO_IOS`, `CISCO_XR`, `CISCO_NXOS`, `ARISTA_EOS`, and `JUNIPER_JUNOS`.
- **Target files:** `crates/hier_config_codecs/src/management_codecs.rs`, `crates/hier_config_codecs/src/platforms/{cisco_ios.rs,cisco_xr.rs,cisco_nxos.rs,arista_eos.rs,juniper_junos.rs}`, `crates/hier_config_codecs/tests/integration/management_roundtrip.rs`
- **Actions:** Extract shared Cisco/EOS CLI management parsers/emitters in `management_codecs.rs`, add Junos `system` / `snmp` / `event-options` / `lo0` management lowering & emission, mark all lowered nodes in `ConsumedNodes`, and register `StructureRef`s for referenced VRFs, interfaces, and ACLs.
- **Acceptance criteria:** Zero-residual lossless round-trip tests for all 5 platforms in `management_roundtrip.rs` via `cargo test --locked -p hier_config_codecs --test integration management_roundtrip`.
- **Feature flag:** none
- **Risks & mitigations:** Ordering differences in emitted CLI — rely on canonical `Tree::config_to_get_to` zero-remediation-diff assertions rather than raw string equality.

#### Phase 3 — Core Management Lowering & Lossless Emission: Remaining 9 Built-in Platforms (M)

- **Scope:** Bring `ARUBA_AOSCX`, `FORTINET_FORTIOS`, `GENERIC`, `HP_COMWARE5`, `HP_PROCURVE`, `HUAWEI_VRP`, `NOKIA_SRL`, `RUCKUS_FASTIRON`, and `VYOS` to parity on core `ManagementConfig` lowering and emission.
- **Target files:** `crates/hier_config_codecs/src/management_codecs.rs`, `crates/hier_config_codecs/src/platforms/{aruba_aoscx.rs,fortinet_fortios.rs,generic.rs,hp_comware5.rs,hp_procurve.rs,huawei_vrp.rs,nokia_srl.rs,ruckus_fastiron.rs,vyos.rs}`, `crates/hier_config_codecs/tests/integration/management_roundtrip.rs`
- **Actions:** Implement lowering and rendering for `NTP`, `DNS`, `AAA`, `SSH`, `syslog`, and `SNMPv2c` across all 9 remaining built-in codecs so all 14 `Platform` variants stay in lockstep.
- **Acceptance criteria:** All 14 `Platform` variants pass lossless management round-trip and `ConsumedNodes` residual-reduction checks via `cargo test --locked -p hier_config_codecs --test integration management_roundtrip`.
- **Feature flag:** none
- **Risks & mitigations:** `GENERIC` platform has minimal driver rules — restrict `GENERIC` management lowering to unambiguous standard stanzas and preserve unknown lines in `ResidualConfig`.

### Milestone B — Full-Box Golden Corpus, Advanced Observability (`SNMPv3`, `gNMI`, `NetFlow`) & Ring 2 Extensions

- **Exit check:** `cargo test --locked -p hier_config_codecs --test integration golden_full_box_coverage`

#### Phase 4 — Curate 14-Platform Full-Box Golden Corpus & Residual Coverage Harness (S)

- **Scope:** Close the corpus blind spots identified in the baseline audit by adding one realistic, sanitized full-box production configuration per built-in `Platform` (14 files) plus a coverage harness measuring `(Ring 1 + Ring 2) / Total Lines`.
- **Target files:** `testdata/golden_full_box/` (14 `.conf` files + `README.md`), `crates/hier_config_codecs/tests/integration/golden_full_box_coverage.rs`
- **Actions:** Author realistic, secret-free (synthetic placeholder hashes/keys only) full-box configurations including `SNMPv3` USM, streaming telemetry/`gNMI`/`NETCONF`, `NetFlow`/`IPFIX`/`sFlow`, multi-line delimited banners, and representative hardware/platform stanzas across all 14 platforms.
- **Acceptance criteria:** Harness parses all 14 golden configs without error and enforces per-platform modeled-line floor ratchets via `cargo test --locked -p hier_config_codecs --test integration golden_full_box_coverage`.
- **Feature flag:** none
- **Risks & mitigations:** Multi-line banner delimiters (`^C`, `EOF`) interacting with line-oriented tree parsing — test stock platform preprocessors and tree indentation rules explicitly on banner blocks.

#### Phase 5 — Advanced Observability (`SNMPv3`, `NetFlow`/`sFlow`, `gNMI`/`NETCONF`, Banners) & Ring 2 `VendorExtension` Codecs (M)

- **Scope:** Implement lowering and lossless emission for `SNMPv3` (views, groups, USM auth/priv with `SecretValue`), `NetFlow`/`IPFIX`/`sFlow`, `gNMI`/`NETCONF`/`RESTCONF`, banners, and Ring 2 `VendorExtension` variants across all 14 platforms, ratcheting the golden-corpus floor to **>= 95%**.
- **Target files:** `crates/hier_config_codecs/src/management_codecs.rs`, `crates/hier_config_codecs/src/vendor_ext_codecs.rs`, `crates/hier_config_codecs/tests/integration/golden_full_box_coverage.rs`
- **Actions:** Populate `ObservabilityConfig` and `VendorExtension` across all 14 platform codecs; enforce `>= 95%` modeled lines (`< 5%` residual) across the 14-platform golden suite.
- **Acceptance criteria:** `cargo test --locked -p hier_config_codecs --test integration golden_full_box_coverage` passes with `>= 95%` modeled line ratio on every built-in `Platform` and zero remediation diff on re-render.
- **Feature flag:** none
- **Risks & mitigations:** Over-modeling obscure one-off hardware knobs — cap Ring 2 to recurring operational stanzas (TCAM, breakouts, daemons, feature flags, system MTU) and leave `< 1–5%` rare hardware lines cleanly in Ring 3.

### Milestone C — Cross-Vendor Translation (`Platform A -> Platform B`) & Verification Questions

- **Exit check:** `uv run --no-sync ./scripts/build.py lint-and-test && cargo test --locked --workspace`

#### Phase 6 — Cross-Vendor Translation Engine (`MigrationSpec` + `TranslationReport` + Closed-Loop Proof) (M)

- **Scope:** Implement deterministic `Platform A -> Platform B` translation with canonical interface/VRF rewriting, Ring 2 adapter/disposition classification (`MappedEquivalent`, `SafeTargetDefaultDrop`, `ManualHardwareReview`), strict fail-closed vs. audit reporting, and closed-loop dataplane/policy equivalence verification.
- **Target files:** `crates/hier_config_codecs/src/translate.rs`, `crates/hier_config_codecs/src/lib.rs`, `crates/hier_config_questions/tests/integration/cross_vendor_translation.rs`
- **Actions:** Implement `MigrationSpec`, `TranslationReport`, and `translate_device()`; test cross-vendor pairs across the 14 platforms (e.g., `CISCO_IOS -> ARISTA_EOS`, `CISCO_XR -> JUNIPER_JUNOS`, `CISCO_NXOS -> NOKIA_SRL`, `HP_PROCURVE -> ARUBA_AOSCX`, `FORTINET_FORTIOS -> VYOS`) and prove post-translation packet & BGP policy equivalence via `DifferentialReachabilityQuestion` and `CompareRoutePoliciesQuestion`.
- **Acceptance criteria:** `cargo test --locked -p hier_config_questions --test integration cross_vendor_translation` passes both `RenderMode::Strict` fail-closed negative tests and `RenderMode::Audit` closed-loop equivalence proofs.
- **Feature flag:** none
- **Risks & mitigations:** Interface reference missed during rename — add a structural invariant test asserting zero `undefinedReferences` on every translated `Platform B` config.

#### Phase 7 — Management & Vendor-Extension Questions, `SiteSymmetry` Integration, Declarative v1 Scenarios & Python Facade (M)

- **Scope:** Expose `ManagementPostureQuestion`, `TelemetryAndFlowQuestion`, and `VendorExtensionsQuestion` in Rust and Python, integrate Ring 1b + Ring 2 structural fingerprints into `SiteSymmetryQuestion`, expose `NeutralConfig.translate_to(...)` in Python, regenerate `_hier_config_rust.pyi`, and update docs.
- **Target files:** `crates/hier_config_questions/src/management_questions.rs`, `crates/hier_config_py/src/{neutral.rs,lazy_snapshot.rs}`, `hier_config/experimental/{neutral.py,network_namespaces.py}`
- **Actions:** Wire the new questions into `LazySnapshot`, `Network.hygiene`, declarative `schema_version: 1` scenario checks (`testdata/scenarios/native/management_and_translation_mcdc.json`), and PyO3 stubs (`uv run --no-sync ./scripts/build.py generate-stubs`); update `docs/experimental/vendor-neutral-configs.md`, `mkdocs.yml`, and `CHANGELOG.md`.
- **Acceptance criteria:** `uv run --no-sync ./scripts/build.py lint-and-test` (95%+ Python coverage, mypy/pyright/stubtest clean), `uv run --no-sync mkdocs build --strict`, `cargo clippy --locked --workspace --lib --bins -- -D warnings`, and `git diff --exit-code crates/hier_config_core` all exit `0`.
- **Feature flag:** none
- **Risks & mitigations:** Lazy hydration regression on forwarding-only queries — add a `poison_canary` / `LazySnapshotStats` test proving `ForwardingOnly` queries do not allocate `ManagementConfig` when unrequested.

## Testing Strategy

- **Unit tests (`hier_config_ir`, `hier_config_codecs`):** Serde round-trips, `SecretValue` redaction for `TACACS+`/`RADIUS`/`NTP`/`SNMPv3`/user hashes, `Arc<ManagementConfig>` deduplication, struct size budget assertions (`compact_ir_and_dataplane_struct_size_budgets`), and `MigrationSpec` port-map rewriting.
- **14-Platform Golden & Round-Trip Integration Tests (`hier_config_codecs`):** Lossless `lower_tree -> render_tree -> config_to_get_to == empty` checks and `>= 95%` modeled-line ratchets across all 14 built-in `Platform` variants.
- **Closed-Loop Cross-Vendor Translation Proofs (`hier_config_questions`):** `Platform A -> Platform B` translation followed by `UndefinedReferencesQuestion` (`== 0`), `DifferentialReachabilityQuestion` (BDD zero packet-disposition drift), and `CompareRoutePoliciesQuestion` (Minesweeper zero BGP route-policy drift).
- **Declarative Scenario v1 & Lazy/Eager Parity (`testdata/scenarios/native/`):** `schema_version: 1` MC/DC perturbations flipping weak `SSH`/`SNMP`/missing-`VRF` management controls and verifying identical answers across eager `NetworkSnapshot` and demand-driven `LazySnapshot`.
- **Quality Gates:** `uv run --no-sync ./scripts/build.py lint-and-test`, `cargo fmt --check`, `cargo clippy --locked --workspace --lib --bins -- -D warnings`, `cargo test --locked --workspace --all-features`, and `uv run --no-sync mkdocs build --strict`.

## Observability

- **Metrics & Diagnostics:** Extend `LazySnapshotStats` and `FleetUnknownsSummaryQuestion` with per-ring line accounting (`ring1_forwarding_lines`, `ring1_management_lines`, `ring2_vendor_ext_lines`, `ring3_residual_lines`) so engineers and CI benchmarks can track exact modeled-configuration percentages per platform and per fleet snapshot, alongside structured `TranslationReport` counts (`mapped_equivalents`, `safe_drops`, `manual_reviews`).

## Security Considerations

Per the shared baseline `security.instructions.md` (installed in `.github/instructions/` by `standardize-repo`).

- **PCI scope:** **adjacent** for the cardholder data environment (CDE) — `hier_config` analyzes and generates network/firewall/router configurations that may govern CDE segmentation, administrative access (`SSH`/`AAA`/`SNMPv3`), and audit logging (`syslog`/`NTP`).
- **Security implications:** Management configurations contain high-value credentials (`TACACS+`/`RADIUS` shared secrets, `NTP` MD5/SHA keys, `SNMPv3` auth/priv passphrases, local break-glass password hashes, `TLS` key references). Cross-vendor translation also touches administrative ACLs (`SSH` `access-class`, `SNMP` community ACLs, `CoPP`) where a silently dropped ACL binding during `Platform A -> Platform B` migration would expose management interfaces.
- **Controls/review:**
  1. **Mandatory `SecretValue` wrapping:** Every credential or key field in `ManagementConfig` and `VendorExtension` must use `SecretValue` (`crates/hier_config_ir/src/secret.rs`), redacting to `<redacted>` in `Debug`, `Display`, tabular `AnswerTable` outputs, and `to_json(include_secrets=false)`. Golden test fixtures must use clearly synthetic placeholder strings only—never real hashes or keys.
  2. **Fail-closed ACL & VRF translation:** If a management service (`SSH`, `SNMP`, `gNMI`, `HTTP`) references an ACL or VRF that cannot be lowered or mapped on the target platform, `translate_device()` must fail closed in `RenderMode::Strict` and flag a `High`-severity `ManualHardwareReview` item in `RenderMode::Audit`—never emit an unguarded management listener silently.
  3. **Dependency & unsafe-code hygiene:** Zero new runtime dependencies (`AGENTS.md` Rule 11) and `#![forbid(unsafe_code)]` across all crates.

## Open Questions

Resolve each into a decision or follow-up issue before ✅ Shipped.

- [x] How should existing management fields on `NeutralConfig` (`dns_servers`, `ntp_servers`, `aaa_servers`, `aaa_login_lists`, `snmp_communities`) be handled? — resolved: Consolidate into `ManagementConfig` and keep thin delegating accessors on `NeutralConfig`.
- [x] Which vendor set should Phase 1–2 target for 95%+ full-box modeling and `Platform A -> Platform B` translation? — resolved: All 14 built-in `Platform` variants in lockstep from Phase 1.
- [x] How should cross-vendor translation handle Ring 2 hardware-specific stanzas (e.g., TCAM carving, EEM scripts) with no target equivalent? — resolved: Fail closed in `Strict` mode; emit structured `TranslationReport` (`Mapped` / `Safe-Drop` / `Manual-Review`) in `Audit` mode.

## Cross-references

- [Vendor-Neutral Configs Guide](../../experimental/vendor-neutral-configs.md)
- [Memory & Data Structures Architecture](../../experimental/architecture/memory-and-data-structures.md)
- [Scenario-Driven MC/DC Testing Plan](../../experimental/verification/mcdc-scenario-testing-plan.md)
- [Core Architecture](../../dev/architecture.md)
- `crates/hier_config_ir/src/schema.rs` (`NeutralConfig`, `NeutralDeviceConfig`)
- `crates/hier_config_ir/src/residual.rs` (`ConsumedNodes`, `ResidualConfig`)
- `crates/hier_config_questions/src/unknowns.rs` (`FleetUnknownsSummaryQuestion`, `EpistemicVerdict`)
