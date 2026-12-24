# Pure-Rust Command-Line Interface (`hier-config` / `hcfg`)

`hier_config` v4 ships a standalone, zero-Python-runtime Rust CLI (`crates/hier_config_cli`) providing two identical binaries: **`hier-config`** and the short alias **`hcfg`**.

It starts in milliseconds, defaults to `LazySnapshot` demand-driven hydration (with optional `.hier_index` sidecars) for multi-device fleets, redacts secrets by default, and emits deterministic CI exit codes across remediation, semantic compliance, equivalence-proven Safe Prune, Three-Ring IR workflows, credential hygiene, dataplane verification, Policy-as-Code auditing, declarative scenario testing, and embedded Studio/MCP servers.

---

## Building & Installing

Build the release binaries directly from the workspace:

```bash
cargo build --release --locked -p hier_config_cli
```

Both `target/release/hier-config` and `target/release/hcfg` are produced. To install them onto your `$PATH`:

```bash
cargo install --path crates/hier_config_cli --locked
```

---

## Deterministic CI Exit Codes

Every subcommand follows a uniform exit-code contract for CI pipelines, Git hooks, and automation wrappers:

| Exit Code | Meaning | Typical Triggers |
|---:|---|---|
| `0` | **Success** | Clean execution, zero drift under `--check`, all `audit` or `scenario` assertions passed |
| `1` | **Operational / Usage Error** | Invalid CLI arguments, missing files, parse/JSON errors, disallowed bind address |
| `2` | **Verification Failure or Drift** | Non-empty remediation with `--check`, failed `audit` or `scenario` assertion, dirty `scan-secrets --verify-clean`, non-empty `diff --check` |
| `3` | **Epistemic Gate Failure** | `--require-proven` specified, but `EpistemicVerdict` is `Conditional` or `Unverifiable` due to unmodeled residuals |

---

## Output Formats & `NO_COLOR`

Tabular commands accept `--output <FORMAT>`:

- `auto` *(default)* — Unicode box-drawing `table` when stdout is a TTY, `json` when piped
- `table` — Unicode box-drawing table (honors the `NO_COLOR` environment variable)
- `json` — Structured JSON object (`columns` + `rows`)
- `ndjson` — Newline-delimited JSON objects (one row per line)
- `csv` — RFC 4180 CSV
- `markdown` — GitHub Flavored Markdown table
- `sarif` — SARIF v2.1.0 report (for GitHub Code Scanning / CI annotations)
- `junit` — JUnit XML test report

---

## Command Reference

### 1. Core Remediation, Parsing & Views

#### `remediate`

Compute minimal remediation or rollback commands between running and intended configurations.

```bash
hcfg remediate --platform cisco_ios running.cfg intended.cfg
hcfg remediate -p juniper_junos running.conf intended.conf --rollback --format netconf-xml
hcfg remediate -p arista_eos running.cfg intended.cfg --include-tags bgp,acl --check
```

Key flags:

- `-p, --platform <PLATFORM>` — Vendor platform slug (e.g., `cisco_ios`, `arista_eos`, `juniper_junos`, `cisco_xr`, `cisco_nxos`)
- `--rollback` — Emit rollback configuration instead of forward remediation
- `--format <cli|netconf-xml|gnmi-json>` — Output format (default `cli`)
- `--include-tags <TAGS>` / `--exclude-tags <TAGS>` — Comma-separated tag filters
- `--check` — Exit with code `2` if remediation is non-empty

#### `compliance`

Run the **Semantic Compliance Diamond** (`running`, `future`, `intended`, `post_rollback`), optional tag-domain confinement checks, stepwise `S_0 -> S_1 -> ... -> S_k` intermediate trajectory hazard verification, and topological safe reordering.

```bash
# Run full Semantic Compliance Diamond with stepwise trajectory and safe reordering
hcfg compliance --running edge1_running.cfg --intended edge1_intended.cfg -p cisco_ios --stepwise --reorder

# Verify that a tag-filtered change only mutates allowed NeutralConfig domains
hcfg compliance --running edge1_running.cfg --intended edge1_intended.cfg -p cisco_ios \
  --include-tags ntp --tag ntp --allowed-domains management --format table
```

Key flags:

- `--running <PATH>` — Path to the running configuration file (`S_0`)
- `--intended <PATH>` — Path to the intended target configuration file
- `-p, --platform <PLATFORM>` — Vendor platform slug (e.g., `cisco_ios`, `arista_eos`, `juniper_junos`)
- `--include-tags <TAGS>` / `--exclude-tags <TAGS>` — Comma-separated tag filters for remediation
- `--stepwise` — Evaluate intermediate trajectory states `S_0 -> S_1 -> ... -> S_k` for transient hazards
- `--reorder` — Run topological safe reordering when transient hazards exist
- `--allowed-domains <DOMAINS>` / `--forbidden-domains <DOMAINS>` — Comma-separated `NeutralConfig` domains for tag-confinement verification
- `--tag <LABEL>` — Logical tag label used in the confinement report (default `default`)
- `--format <json|table>` — Output format (default `json`)

#### `future`

Predict the resulting device configuration after applying a remediation config.

```bash
hcfg future -p cisco_nxos running.cfg remediation.cfg --verify-idempotent
```

Key flags: `-p/--platform`, `--prune-empty`, `--verify-idempotent` (exits `2` if applying the remediation a second time still produces changes).

#### `parse`

Parse and normalize a vendor configuration into hierarchical, flat `set`, or JSON form.

```bash
hcfg parse -p juniper_junos flat_set.conf --to hierarchical
hcfg parse -p cisco_ios edge01.cfg --to json
```

Key flags: `-p/--platform`, `--to <hierarchical|set|json>`.

#### `view`

Inspect structured device view sections (`summary`, `interfaces`, `vlans`).

```bash
hcfg view -p arista_eos leaf01.cfg --section interfaces --output table
```

#### `platforms`

List all supported core drivers and extended bidirectional codecs.

```bash
hcfg platforms --output table
```

---

### 2. Credential Hygiene (`redact`, `encrypt`, `decrypt`, `scan-secrets`)

All keyed commands read the symmetric key from the environment variable named by `--key-env` (default `HCFG_REDACT_KEY`).

```bash
# Equality-preserving HMAC redaction ($HC_HMAC$) across a file or directory
export HCFG_REDACT_KEY="my-team-secret-key"
hcfg redact snapshots/raw/ -o snapshots/redacted/ --mode hmac --verify-clean

# Authenticated encryption ($HC_ENC$) and decryption
hcfg encrypt edge01.cfg -o edge01.enc.cfg
hcfg decrypt edge01.enc.cfg -o edge01.dec.cfg

# CI secret scanner (exits 2 on unredacted secrets or non-deployable placeholders)
hcfg scan-secrets snapshots/redacted/ --verify-clean
hcfg scan-secrets staging/ --check-deployable --output json
```

---

### 3. Three-Ring IR (`model`)

Work with vendor-neutral `NeutralConfig` / `DeviceConfig` IR, layered intent merges, semantic diffs, and cross-vendor translation. Secret fields are redacted by default unless `--reveal-secrets` is passed.

```bash
# Lower vendor CLI into DeviceConfig JSON
hcfg model lower -p cisco_ios edge01.cfg -o edge01.device.json --mode full

# Render NeutralConfig / DeviceConfig back to vendor CLI
hcfg model render -p arista_eos intent.json --mode strict -o edge01.eos.cfg

# Deep-merge layered intent JSON overlays
hcfg model merge defaults.json spine_role.json spine01.json -o compiled_spine01.json --validate

# Semantic diff between two configs (exits 2 on drift under --check)
hcfg model diff old_edge01.cfg new_edge01.cfg -p cisco_ios --check

# Cross-vendor translation with optional MigrationSpec
hcfg model translate edge01_ios.cfg --from cisco_ios --to arista_eos --mode model-only

# Export Draft 2020-12 NeutralConfig JSON Schema or validate intent files
hcfg model schema > neutral_config.v1.schema.json
hcfg model validate intent/*.json
```

---

### 4. Fleet Residuals & Privacy-Safe Agent Bundles (`residuals`)

Audit unmodeled residual lines and epistemic unknowns across a single config file or a full fleet snapshot directory.

```bash
# Fleet Pareto summary by platform
hcfg residuals snapshots/fleet/ --top 25 --by-platform --output table

# Single-file line-level inspection with epistemic gate (exits 3 if not Proven)
hcfg residuals edge01.cfg -p cisco_ios --show-lines --require-proven

# Export a privacy-safe, zero-PII JSON diagnostic agent bundle for codec-gap closure
hcfg residuals snapshots/fleet/ --agent-bundle --top 25 > residual_bundle.json
```

Key flags:

- `-p, --platform <PLATFORM>` — Platform override (single-file) or platform filter (`--agent-bundle`)
- `--top <N>` — Limit output to the top `N` residual patterns/clusters
- `--by-platform` — Aggregate fleet residuals by platform
- `--show-lines` — Emit individual residual lines in single-file mode
- `--agent-bundle` — Invoke `ResidualAgentBundleQuestion` and emit a privacy-audited JSON `ResidualAgentBundle` (scrubs customer IPs, hostnames, descriptions, and secrets/tokens)
- `--require-proven` — Exit with code `3` if the epistemic verdict is not `Proven`

#### `prune`

Run the **Automated Dead-Config & Technical-Debt Decommissioner (`Safe Prune`)** against a snapshot directory, flat config directory, single config file, or declarative scenario JSON file. Candidates are proven behaviorally equivalent before emitting minimal vendor CLI remediation and exact rollback commands.

```bash
# Inspect dead-config candidates across a fleet snapshot
hcfg prune ./snapshots/fabric --categories unused_structures,shadowed_rules,orphan_vlans

# Prune specific devices and emit minimal vendor remediation and rollback CLI
hcfg prune ./snapshots/fabric --nodes "leaf-*" --categories unused_structures --emit-remediation --emit-rollback

# Emit machine-readable SafePruneReport JSON for a single config
hcfg prune edge01.cfg --format json
```

Key flags:

- `<TARGET>` — Snapshot directory, flat config directory, single config file, or scenario JSON file
- `--nodes <GLOBS>` (alias `--node`) — Filter target devices by comma-separated or repeatable globs (e.g., `leaf-*`)
- `--categories <CATS>` (alias `--category`) — Filter prune categories (`unused_structures`, `shadowed_rules`, `orphan_vlans`)
- `--emit-remediation` — Emit minimal vendor CLI remediation commands per device
- `--emit-rollback` — Emit exact vendor CLI rollback commands per device
- `--format <table|json>` (alias `--output`) — Output format (default `table`)
- `--eager` / `--stats` — Force full-fleet eager hydration or print hydration metrics to `stderr`

#### `segmentation`

Verify **PCI DSS v4.0.1** and **Purdue / `IEC 62443`** zone-and-conduit segmentation
against a JSON zone/conduit policy. The command proves isolation exhaustively over
IPv4 and IPv6 for every ordered zone pair, with concrete counterexamples, and can add
`N-1` failover proofs. It also checks the conduit ledger, Purdue conduit-legality laws,
and three-tier PCI scope, and can emit a prune pack for expired conduits or a signed
evidence bundle. The [traceability register](../experimental/verification/pci-purdue-traceability.md)
maps each check to requirements.

```bash
# Audit (exit code 2 when any finding is at or above --fail-on, default high)
hcfg segmentation ./snapshots/store --policy zones.json --as-of 2026-06-01

# Per zone-pair / family isolation proofs, including N-1 failover scenarios
hcfg segmentation ./snapshots/store --policy zones.json --view proofs --failover

# Three-tier PCI scope and ranked Scope-Reduction Optimizer candidates
hcfg segmentation ./snapshots/store --policy zones.json --view scope
hcfg segmentation ./snapshots/store --policy zones.json --view reduction

# Remediation + rollback that remove permits only reachable via expired/disabled conduits
hcfg segmentation ./snapshots/store --policy zones.json --view prune

# HMAC-SHA256-signed evidence bundle, then offline verification
HC_SEGMENTATION_KEY=<hex-or-passphrase> hcfg segmentation ./snapshots/store \
  --policy zones.json --view evidence --sign --key-id qsa-2026 --format json > evidence.json
HC_SEGMENTATION_KEY=<hex-or-passphrase> hcfg segmentation ./snapshots/store --verify evidence.json
```

Minimal policy:

```json
{
  "schema_version": 1,
  "zones": [
    {"id": "CDE", "kind": "pci_cde", "selectors": ["prefix=10.10.50.0/24", "prefix=2001:db8:50::/64"]},
    {"id": "CORP", "kind": "internal", "selectors": ["prefix=10.10.10.0/24"]}
  ],
  "conduits": [
    {"id": "corp-to-pos-api", "from_zone": "CORP", "to_zone": "CDE",
     "allowed_services": ["tcp/443"], "dst_prefixes": ["10.10.50.10/32"],
     "justification": "POS settlement API", "owner": "payments-team",
     "last_reviewed": "2026-03-01", "approved_until": "2026-12-31"}
  ]
}
```

Key flags:

- `<TARGET>` — Snapshot directory, flat config directory, single config file, or scenario JSON file
- `--policy <FILE>` — Zone/conduit policy JSON (required except with `--verify`)
- `--view <audit|proofs|scope|reduction|prune|evidence>` — Output section (default `audit`)
- `--as-of <YYYY-MM-DD>` — Evaluation date for conduit review/expiry checks
- `--checks <IDS>` — Restrict to comma-separated check IDs (e.g. `zone_isolation,conduit_expired`)
- `--failover` / `--max-failure-scenarios <N>` — Add `N-1` device/link failure isolation proofs
- `--min-severity <SEV>` / `--fail-on <SEV>` — Finding filter and exit-code threshold (`info` … `critical`)
- `--sign`, `--signing-key-env <VAR>` (default `HC_SEGMENTATION_KEY`), `--key-id <ID>` — Sign the evidence bundle
- `--verify <BUNDLE>` — Verify an evidence bundle's digest (and signature when a key is available)
- `--format <auto|table|json|ndjson|csv|markdown>` — Output format
- `--eager` / `--stats` — Hydration controls

---

### 5. Dataplane & Policy Verification (`trace`, `reach`, `diff`, `multicast`, `acl`, `policy`)

All snapshot commands accept `-s / --snapshot <PATH>` (a snapshot directory with `configs/`, a flat config directory, or a declarative scenario JSON file). They default to `LazySnapshot` hydration; pass `--eager` to hydrate all devices upfront and `--stats` to print hydration and timing metrics to `stderr`.

```bash
# Concrete or bidirectional traceroute
hcfg trace -s ./fabric --src leaf1:Ethernet1 --dst 10.20.30.40 --dport 443 --proto tcp --bidirectional

# Symbolic all-packets reachability
hcfg reach -s ./fabric --src leaf1 --dst 10.100.0.0/16 --dport 5432 --proto tcp

# Differential reachability or routing diff between base and candidate snapshots
hcfg diff --base ./snapshots/prod --candidate ./snapshots/pr-142 --check --output sarif
hcfg diff --base ./snapshots/prod --candidate ./snapshots/pr-142 --routes

# Multicast forwarding tree, RPF audit, and MVPN PMSI analysis
hcfg multicast trace -s ./sp-core --src 10.1.1.10 --group 239.1.1.1 --vrf CUSTOMER_A
hcfg multicast rpf   -s ./sp-core --check
hcfg multicast mvpn  -s ./sp-core

# ACL packet testing and shadowed-line detection
hcfg acl test   -s ./fabric --node fw01 --filter OUTSIDE_IN --src 198.51.100.10 --dst 10.0.0.5 --dport 443
hcfg acl shadow -s ./fabric --check

# Symbolic route-policy search (Minesweeper)
hcfg policy search -s ./fabric --node border01 --policy ISP_IN --prefix 0.0.0.0/0 --action permit
```

---

### 6. Universal Question Catalog (`query` / `q`)

Dispatch any of the 120+ verification questions in `hier_config_questions` with uniform post-processing (`--where`, `--select`, `--sort`, `--limit`). Both `snake_case` and `kebab-case` question names are accepted.

```bash
# Discover available questions
hcfg query --list
hcfg query --describe bgp-session-compatibility

# Run questions with filtering, projection, sorting, and limits
hcfg q bgp-session-compatibility -s ./fabric --where "status != UNIQUE_MATCH"
hcfg q routes -s ./fabric --node wan-edge-1 --select node,network,protocol,next_hop_ip --sort network:asc --limit 20
hcfg q mpls-lfib -s ./sp-core --param vrf=CUSTOMER_A --output json

# Differential comparison between a baseline (--reference) and candidate (-s) snapshot
hcfg q routes --reference ./running -s ./intended --output json
hcfg q reachability --reference ./running -s ./intended --assert-zero-results

# What-if fork comparison (deactivates nodes/interfaces or merges added configs in-memory)
hcfg q routes -s ./running --fork '{"deactivate_nodes":["r2"]}' --include-unchanged
hcfg q bgp-session-compatibility -s ./running --fork forks/link_down.json --exclude-one-table-keys --assert-num-results 0
```

Differential & count-assertion flags on `query`:

- `--reference <DIR|FILE>` — Baseline snapshot for two-snapshot comparison (exits with code `2` if any diff rows are present, unless overridden by `--assert-zero-results` / `--assert-num-results`)
- `--fork <JSON|FILE>` — What-if `SnapshotFork` JSON spec (inline `{...}` or file path); without `--reference`, compares `-s` (baseline) against its fork (candidate)
- `--include-unchanged` — Retain unchanged rows in differential output
- `--exclude-one-table-keys` — Inner-join diff (omit keys present in only one snapshot)
- `--assert-zero-results` — Exit with code `2` if the final (post-`--where`/`--limit`) table has any rows
- `--assert-num-results <N>` — Exit with code `2` unless the final table has exactly `N` rows

---

### 7. Policy-as-Code Auditing, Sidecar Index, Topology & Scenario Runner (`audit`, `index`, `topology`, `scenario`)

#### `audit`

Evaluate a `NetworkAuditSuite` JSON policy file against a snapshot, or differentially across two snapshots (`--reference` / `--fork`). Assertions with `"severity": "soft"` emit `[WARN]` in text output, `"level": "warning"` in SARIF, and `<system-out>` (without `<failure>`) in JUnit, without failing the exit code.

```bash
hcfg audit -s ./fabric --policy audits/prod_invariants.json --require-proven --output sarif
hcfg audit -s ./fabric --policy audits/prod_invariants.json --output junit
hcfg audit --reference ./running -s ./intended --policy audits/change_gate.json --output sarif
hcfg audit -s ./running --fork '{"deactivate_nodes":["spine1"]}' --policy audits/resilience.json
```

#### `index`

Build, verify, and inspect content-addressed `HCIDX001` `.hier_index` sidecars for instant `LazySnapshot` startup on multi-thousand-device fleets.

```bash
# Build a .hier_index sidecar (in-place or in an external cache directory)
hcfg index build ./snapshots/fleet
hcfg index build ./snapshots/fleet --cache-dir ~/.cache/hier_config/indices --json

# Verify BLAKE3 trailer MAC, inventory fingerprint, and optional full file hashes
hcfg index verify ./snapshots/fleet --verify-hashes

# Inspect header metadata, CSR graph stats, and platform breakdown
hcfg index inspect ./snapshots/fleet
```

Key flags: `-o/--output` and `--cache-dir` (`build`), `--index` and `--verify-hashes` (`verify`), `--inventory` (`build`, `verify`), `--json` (all subcommands).

#### `topology`

Export topology edge summaries or Mermaid/Graphviz DOT/JSON diagrams.

```bash
hcfg topology -s ./fabric --format summary
hcfg topology -s ./fabric --format mermaid > topology.mmd
hcfg topology -s ./fabric --format dot > topology.dot
```

#### `scenario`

Execute one or more declarative `schema_version: 1` JSON scenario files (or directories of `*.json` scenarios) and optionally verify `LazySnapshot` query parity against eager `NetworkSnapshot`.

```bash
hcfg scenario testdata/scenarios/native/bgp_session_mcdc.json --verify-lazy-parity
hcfg scenario testdata/scenarios/native/ --verify-lazy-parity --fail-fast --output table
```

Key flags:

- `--verify-lazy-parity` — Compares `LazySnapshot` answers (`node_properties`, `interface_properties`, `bgp_session_compatibility`, `routes`) against eager `NetworkSnapshot` and fails with exit code `2` on any discrepancy
- `--fail-fast` — Stop after the first failing scenario
- `--output <FORMAT>` — Output format

---

### 8. Embedded HTTP Studio Server & MCP (`serve`, `mcp`)

`hcfg` embeds `hier_config_server` directly so you can launch the local REST/OpenAPI/Studio server or a stdio Model Context Protocol (MCP) server for IDEs and AI agents without a separate binary.

```bash
# Start local HTTP REST/OpenAPI server (binds 127.0.0.1:8080 by default)
hcfg serve --snapshot ./fabric --listen 127.0.0.1:8080 --enable-mcp

# Start from a declarative server configuration file
hcfg serve --config ~/.config/hier_config/server.json --read-only

# Start stdio MCP server for local IDE / agent integration
hcfg mcp --snapshot ./fabric --read-only
```

Binding to a non-loopback address (e.g., `0.0.0.0:8080`) with `--auth none` is refused with exit code `1` unless `--allow-insecure-bind` or an authentication mode (`--auth proxy-headers` / `--auth bearer-token`) is explicitly configured.

---

### 9. Shell Completions (`completions`)

Generate deterministic completion scripts for `bash`, `zsh`, `fish`, `elvish`, or `powershell`:

```bash
# Zsh (for hcfg)
hcfg completions zsh > ~/.zfunc/_hcfg

# Bash (for hier-config)
hier-config completions bash --bin hier-config > ~/.local/share/bash-completion/completions/hier-config

# Fish
hcfg completions fish > ~/.config/fish/completions/hcfg.fish

# Elvish
hcfg completions elvish > ~/.config/elvish/lib/hcfg.elv

# PowerShell
hcfg completions powershell >> $PROFILE
```
