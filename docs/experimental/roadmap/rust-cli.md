# Pure-Rust CLI (`crates/hier_config_cli` — `hier-config` / `hcfg`)

!!! success "Wave 1.1 Pure-Rust CLI Complete (M1–M5 Local Scope Shipped)"
    `crates/hier_config_cli` (binaries `hier-config` and `hcfg`) **is fully shipped for Wave 1.1** without modifying `crates/hier_config_core`. Implemented subcommands:

    - **Core Remediation & Parsing:** `remediate`, `future`, `parse`, `view`, `platforms`
    - **Credential Hygiene:** `redact`, `encrypt`, `decrypt`, `scan-secrets`
    - **Three-Ring IR:** `model { lower, render, merge, diff, translate, schema, validate }`
    - **Residuals & Unknowns:** `residuals` (`--top`, `--by-platform`, `--show-lines`, `--require-proven`, `--agent-bundle`)
    - **Dataplane & Policy Verification:** `trace`, `reach`, `diff`, `multicast`, `acl`, `policy`
    - **Universal Question Catalog:** `query` (alias `q`) across 120+ questions (`--where`, `--select`, `--sort`, `--limit`)
    - **Policy-as-Code, Topology & Scenarios:** `audit` (`table`, `json`, `ndjson`, `csv`, `markdown`, `sarif`, `junit`, `--require-proven`), `topology` (`summary`, `mermaid`, `dot`, `json`), `scenario` (`--verify-lazy-parity`, `--fail-fast`)
    - **Embedded Server & Developer Ergonomics:** `serve` (local HTTP/REST/Studio server), `mcp` (stdio MCP server), `completions` (`bash`, `zsh`, `fish`, `elvish`, `powershell`)
    - **Documentation & Execution Contracts:** User guide at [`docs/user/cli.md`](../../user/cli.md), `LazySnapshot`-by-default (`--eager`, `--stats`), and deterministic CI exit codes (`0`/`1`/`2`/`3`).

    **Future-wave CLI wrappers (tracked with their respective Wave 1.3+ / Wave 2+ features):** `compliance` (Wave 1.3), `prune` (Wave 1.4), `facts` (Wave 2.1), `diagnose` (Wave 2.8), `audit --envelope` (Wave 2.9), and release-CI static binary / `uvx` wheel packaging.

This design specifies the standalone, zero-Python-runtime Rust CLI crate (`crates/hier_config_cli`) that exposes `hier_config` v4's capabilities—from classic single-device CLI remediation to Three-Ring `NeutralConfig` / `DeviceConfig` IR workflows, cross-vendor translation, fleet residual Pareto auditing, `LazySnapshot` sub-10ms querying, symbolic ROBDD verification, multicast/MPLS/SRv6 analysis, and Policy-as-Code CI gating—without modifying `crates/hier_config_core`.

---

## 1. Why a Pure-Rust CLI

Every capability in `hier_config` v4 already lives in `pyo3`-free Rust crates:

| Capability | Pure-Rust Crate | Ready Without Python? |
|---|---|---|
| 14 stock `PlatformOps` + `DriverRules`, tree parser, `WorkflowRemediation`, rollback, `future()`, tags, NETCONF XML / gNMI JSON, `ConfigView` | `hier_config_core` | Yes (100%) |
| Three-Ring IR (`DeviceConfig`, `NeutralConfig`, `VendorExtension`, `ResidualConfig`), `merge()`, `semantic_diff()`, Draft 2020-12 JSON Schema | `hier_config_ir` | Yes (100%) |
| 26+ built-in & extended vendor codecs (`CodecRegistry`), `RenderMode::{Strict, ModelOnly}`, `translate_device()` (`MigrationSpec`) | `hier_config_codecs` | Yes (100%) |
| L1/L2/L3/VXLAN/MPLS/SRv6/SD-WAN/STP topology discovery + `SnapshotFactBundle` (`LLDP`, `ARP/MAC`, `BMP`) | `hier_config_topology` | Yes (100%) |
| AWS, Azure & GCP cloud resource lowering into `NeutralConfig` | `hier_config_cloud` | Yes (100%) |
| Control-plane convergence, ROBDD reachability, Minesweeper, concrete/bidirectional traceroute, MPLS/SRv6 TI-LFA, PIM/MVPN/EVPN-SMET/BIER multicast | `hier_config_dataplane` | Yes (100%) |
| 120+ `AnswerTable` questions, `LazySnapshot` (`< 5 ms` Tier 0 queries), `NetworkAuditSuite` JSON policies, `UnknownsLedger` / `EpistemicVerdict` | `hier_config_questions` | Yes (100%) |
| `VisualGraph` 6-lens topology scene IR, Axum REST/OpenAPI/SARIF/MCP server, and Reachability Studio UI | `hier_config_viz`, `hier_config_server`, `hier_config_ui` | Yes (100%) |

A single static ~10 MB binary (`hier-config`, with optional short alias `hcfg`) starts in `< 2 ms` (vs. ~150–250 ms for Python + Pydantic import), deploys cleanly into distroless CI runners, Git hooks, Ansible/Terraform `local-exec` steps, and air-gapped jump hosts, and can also be bundled into Python wheels (`uvx hier-config`).

---

## 2. Architecture & Crate Placement

`crates/hier_config_cli` is a leaf workspace crate (`#![forbid(unsafe_code)]`) depending strictly on the pure-Rust crates:

```mermaid
flowchart TD
    CLI["crates/hier_config_cli\n(bin: hier-config / hcfg)"]
    CLI --> Q["hier_config_questions\n(LazySnapshot, Network, 110+ Questions, AuditSuite)"]
    CLI --> C["hier_config_codecs\n(CodecRegistry, Lower/Emit, Translate)"]
    CLI --> CL["hier_config_cloud\n(AWS / Azure / GCP Ingestion)"]
    CLI --> IR["hier_config_ir\n(DeviceConfig, NeutralConfig, Merge, Diff, Schema)"]
    CLI --> CORE["hier_config_core (Untouched)\n(Tree, Driver, WorkflowRemediation, Formats, ConfigView)"]
    Q --> DP["hier_config_dataplane\n(RIB/FIB, ROBDD, Minesweeper, MPLS/SRv6, Multicast)"]
    Q --> TOPO["hier_config_topology\n(L1/L2/L3/Overlay Graph, FactBundle)"]
```

### Core Design Contracts

1. **`LazySnapshot` by Default, Seamless Promotion to `Network`:**
   - Commands accepting `-s / --snapshot <PATH>` default to `LazySnapshot` for Tier 0 / Tier 1 / Cone-of-Influence queries (answering 500-device fleet queries in 4–20 ms), promoting to full `Network` convergence automatically when required.
   - Expose `--eager` to force full-fleet hydration and `--stats` to emit hydrated vs. skipped device counts and timing/RSS metrics to `stderr`.
2. **Universal `AnswerTable` Output Pipeline:**
   - One formatter renders all 120+ questions into `table` (TTY default, Unicode box-drawing + `NO_COLOR`-compliant ANSI), `json` (pipe default), `ndjson`, `csv`, `markdown`, `sarif`, and `junit`.
3. **Deterministic CI Exit Codes:**
   - `0` — Success (audit passed, zero drift under `--check`, reachability satisfied).
   - `1` — Operational, CLI usage, parse, or I/O error.
   - `2` — Verification failure or drift detected (`audit` rule failed, non-empty remediation under `--check`, non-empty `differential-reachability`).
   - `3` — Epistemic gate failure (`--require-proven` set, but `EpistemicVerdict` is `Conditional` or `Unverifiable`).
4. **Secret-Safe by Default:**
   - All `NeutralConfig`, `DeviceConfig`, `semantic-diff`, and `translate` outputs redact `SecretValue` fields unless `--reveal-secrets` is explicitly passed.

---

## 3. Command Taxonomy

Eight cohesive verb groups map directly onto NetDevOps, compliance, and verification workflows:

### 1. Classic CLI Remediation, Compliance Diamond & Secret Hygiene (`remediate`, `compliance`, `redact`, `future`, `parse`, `view`)

```bash
hcfg remediate  --platform cisco_ios running.cfg intended.cfg
hcfg remediate  -p juniper_junos running.conf intended.conf --rollback --format netconf-xml
hcfg remediate  -p arista_eos running/ intended/ --fleet --jobs 8 --report-json drift.json --check
hcfg remediate  -p cisco_xr run.cfg int.cfg --include-tags bgp,acl --rules custom_rules.json
hcfg compliance -p arista_eos running.cfg intended.cfg --verify-diamond --verify-steps --check
hcfg redact     snapshots/raw/ -o snapshots/redacted/ --key-env HCFG_REDACT_KEY --verify-clean
hcfg future     -p cisco_nxos running.cfg remediation.cfg --verify-idempotent
hcfg parse      -p juniper_junos flat_set.conf --to hierarchical
hcfg view       -p arista_eos leaf01.cfg --section interfaces
```

### 2. Three-Ring IR, Intent Layering & Cross-Vendor Translation (`model`)

```bash
hcfg model lower     -p cisco_ios edge01.cfg -o edge01.device.json --mode full
hcfg model render    -p arista_eos intent.json --mode strict -o edge01.eos.cfg
hcfg model merge     defaults.json spine_role.json spine01.json -o compiled_spine01.json --validate
hcfg model diff      old_edge01.cfg new_edge01.cfg -p cisco_ios
hcfg model translate edge01_ios.cfg --from cisco_ios --to arista_eos --spec migration.json --prove-equivalence
hcfg model schema    --export > neutral_config.v1.schema.json
hcfg model validate  intent/*.json
```

### 3. Fleet Residual & Unknowns Pareto Auditing (`residuals`)

```bash
hcfg residuals snapshots/fleet/ --top 25 --by-platform --output table
hcfg residuals edge01.cfg -p cisco_ios --show-lines --unknowns-ledger --require-proven
```

### 4. Dataplane Simulation, Symbolic Reachability & Multicast (`trace`, `reach`, `diff`, `multicast`, `acl`, `policy`)

```bash
hcfg trace           -s ./fabric --src leaf1:Ethernet1 --dst 10.20.30.40 --dport 443 --proto tcp --bidirectional
hcfg reach           -s ./fabric --src "role=leaf" --dst 10.100.0.0/16 --dport 5432 --proto tcp
hcfg diff            --base ./snapshots/prod --candidate ./snapshots/pr-142 --check --output sarif
hcfg multicast trace -s ./sp-core --src 10.1.1.10 --group 239.1.1.1 --vrf CUSTOMER_A
hcfg multicast rpf   -s ./sp-core --check
hcfg multicast mvpn  -s ./sp-core
hcfg acl test        -s ./fabric --node fw01 --filter OUTSIDE_IN --src 198.51.100.10 --dst 10.0.0.5 --dport 443
hcfg acl shadow      -s ./fabric --check
hcfg policy search   -s ./fabric --node border01 --policy ISP_IN --prefix 0.0.0.0/0 --action permit
```

### 5. Universal 120+ Question Catalog (`query` / `q`)

A single declarative `QuestionCatalog` dispatches all 120+ `hier_config_questions` with uniform `--where`, `--select`, `--sort`, and `--limit` post-processing over `AnswerTable`:

```bash
hcfg query --list
hcfg query --describe bgp-session-compatibility
hcfg query bgp-session-compatibility -s ./fabric --where "status != ESTABLISHED"
hcfg query mpls-lfib                 -s ./sp-core --node core-xr-01
hcfg query srv6-ti-lfa-backups       -s ./sp-core
hcfg query site-symmetry             -s ./retail-branches
```

### 6. Policy-as-Code CI Auditing, Safe Prune, Incident Triage & Scenario Runner (`audit`, `prune`, `diagnose`, `scenario`)

```bash
hcfg audit    -s ./fabric --policy audits/prod_invariants.json --envelope budgets/auto_merge.json --require-proven --output junit
hcfg audit    -s ./retail --zones audits/zones.yaml --compliance-pack pci-dss-4.0.1 --evidence-bundle out/q4_pci_evidence.zip
hcfg audit    -s ./plant  --zones audits/purdue_zones.yaml --compliance-pack iec-62443 --check
hcfg prune    -s ./fabric --nodes "dc-prod-*" --prove-equivalence -o remediations/prune/
hcfg diagnose -s ./fabric --syslog "%ASA-4-106023: Deny tcp src outside:198.51.100.10/52314 dst dmz:10.20.30.40/443"
hcfg scenario testdata/scenarios/native/*.json --verify-lazy-parity
```

### 7. Topology, Operational Fact Bundles & Developer Ergonomics (`topology`, `facts`, `platforms`, `completions`)

```bash
hcfg topology    -s ./hybrid-cloud --aws aws_acct1.json --gcp gcp_proj.json --format mermaid
hcfg facts check -s ./fabric --verify-manifest --verify-roundtrip
hcfg platforms
hcfg completions zsh > ~/.zfunc/_hcfg
```

### 8. Embedded Studio UI & MCP Server (`serve`, `mcp`)

```bash
hcfg serve --config ~/.config/hier_config/server.json --listen 127.0.0.1:8080
hcfg mcp   --snapshot ./fabric
```

---

## 4. Dependency Policy & Parser Strategy

`crates/hier_config_cli` uses minimal `clap` v4 (`default-features = false`, `features = ["std", "derive", "env", "help", "usage"]`) alongside existing workspace crates (`serde`, `serde_json`), keeping offline `--locked` Cargo builds fast and leaving `crates/hier_config_core` untouched.

---

## 5. Implementation Status & Remaining Milestones

| Milestone | Status | Scope | Remaining Deliverables & Gates |
|---|---|---|---|
| **M1 — Crate, Parser, Output & Classic Remediation** | **Shipped** | `crates/hier_config_cli` (`cli.rs`, `output.rs`, `cmd_core.rs`, `cmd_completions.rs`) | `remediate`, `future`, `parse`, `view`, `platforms`, and `completions` (`bash`/`zsh`/`fish`/`elvish`/`powershell`) shipped with integration tests. |
| **M2 — Three-Ring IR, Redaction & Residual Auditor** | **Shipped** | `cmd_model.rs`, `cmd_credentials.rs`, `cmd_residuals.rs` | `model {lower,render,merge,diff,translate,schema,validate}`, `redact`/`encrypt`/`decrypt`/`scan-secrets`, and `residuals` (including `--agent-bundle`) shipped; future-wave `compliance` wrapper tracks Wave 1.3. |
| **M3 — Snapshot Loader & Flagship Dataplane Commands** | **Shipped** | `snapshot.rs`, `cmd_dataplane.rs`, `cmd_audit.rs` | `LazySnapshot`-by-default `-s/--snapshot` (`--eager`, `--stats`), `trace`, `reach`, `diff`, `multicast`, `acl`, `policy`, and `topology` (`summary`/`mermaid`/`dot`/`json`) shipped; future-wave `facts` (Wave 2.1) and `diagnose` (Wave 2.8) track their waves. |
| **M4 — Universal Question Catalog, `audit`, `scenario` & Embedded `serve`/`mcp`** | **Shipped** | `cmd_query.rs`, `table_ops.rs`, `cmd_audit.rs`, `cmd_scenario.rs`, `cmd_server.rs` | `query`/`q` (120+ questions with `--where`/`--select`/`--sort`/`--limit`), `audit` (SARIF/JUnit + exit codes `0`/`1`/`2`/`3`), `scenario` (`--verify-lazy-parity`), and embedded `serve`/`mcp` delegation shipped; future-wave `prune` (Wave 1.4) and `audit --envelope` (Wave 2.9) track their waves. |
| **M5 — Docs & Release Packaging** | **Shipped (Docs & Local Gates)** | `docs/user/cli.md`, `mkdocs.yml`, release workflow | User CLI reference (`docs/user/cli.md`, `mkdocs build --strict`), full CLI integration suite, and `git diff --exit-code crates/hier_config_core` clean are shipped; static release binaries (Linux `musl` / macOS / Windows) and optional `uvx hier-config` wheel bundling remain release-engineering follow-ups. |
