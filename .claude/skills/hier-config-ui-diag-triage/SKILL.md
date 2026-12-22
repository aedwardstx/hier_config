---
name: hier-config-ui-diag-triage
description: Use when triaging warnings, slow requests, HTTP 4xx/5xx errors, parse/residual hotspots, question failures, or browser JS errors captured by hier-config-ui / hier-config-server --diag-mode (--diag-log /tmp/hier_config_ui_diag_*.jsonl, GET /api/v1/diagnostics/bundle, or MCP get_diagnostics_bundle) and fixing them in Pareto order under TDD.
---

# Triage & Fix `hier_config_ui` / `hier_config_server` Diagnostics

Systematically consume sanitized diagnostics captured by `--diag-mode` / `--diag-log`, rank findings in Pareto order (highest frequency & severity first), reproduce each root cause with a failing test, apply a minimal fix, and verify zero recurring fingerprints.

Never modify `crates/hier_config_core/`. Keep `#![forbid(unsafe_code)]` and zero new dependencies unless explicitly approved.

## Step 1: Ingest the Active Diagnostics Session

Start the server or Studio UI with diagnostics capture enabled if not already running:

```bash
# Auto-creates /tmp/hier_config_ui_diag_<pid>.jsonl and prints the exact path on startup
cargo run -p hier_config_ui -- --diag-mode --examples-dir examples --scenarios-dir testdata/scenarios/native

# Or specify an explicit log file and custom slow-request threshold (ms)
cargo run -p hier_config_ui -- --diag-log /tmp/hier_config_diag.jsonl --diag-slow-ms 250 --examples-dir examples
```

Then fetch the deduplicated, Pareto-ranked bundle via whichever surface is available:

1. **MCP tool** (preferred for MCP-connected agents): call `get_diagnostics_bundle` (`arguments: {}`).
2. **REST API**:
   ```bash
   curl -s http://127.0.0.1:8080/api/v1/diagnostics/bundle | jq '{total_events, unique_fingerprints, log_path, groups: [.groups[] | {rank, count, level, category, sample_route, sample_message, suggested_entrypoints}]}'
   ```
3. **Browser UI**: click the `Diag (N)` pill in the Studio header and click **Copy Agent Prompt** to paste the sanitized Markdown summary + JSONL file path directly into chat.
4. **Raw JSONL log on disk**: inspect `/tmp/hier_config_ui_diag_<pid>.jsonl` (every line is a redacted `DiagnosticEvent` JSON object with `timestamp_ms`, `level`, `category`, `route`, `snapshot_id`, `message`, `context`, `fingerprint`).

```bash
# Quick Pareto group summary from a local JSONL file
jq -s 'group_by(.fingerprint) | map({fingerprint: .[0].fingerprint, count: length, level: .[0].level, category: .[0].category, route: .[0].route, message: .[0].message}) | sort_by(-.count)' /tmp/hier_config_ui_diag_*.jsonl
```

All strings and JSON contexts in both the JSONL file and bundle API are pre-redacted (passwords, keys, tokens, SNMP communities, `Authorization` headers replaced with `<REDACTED>`). Never paste unredacted customer configs into tests or commit messages.

## Step 2: Pareto Triage & Root-Cause Routing

Always work strictly from **Rank #1 downward** (`count` descending, `error` before `warn`). Route each `category` to its owning crate and test suite:

| Category | Typical Causes | Primary Entrypoints | Target Test Suite |
|----------|----------------|---------------------|-------------------|
| `http_error` | 400 invalid params, 404 missing snapshot/device/stage, 403 sandbox/auth, 500 internal error | `crates/hier_config_server/src/http.rs`, `service.rs`, `auth.rs`, `crates/hier_config_ui/src/router.rs` | `crates/hier_config_server/tests/server_integration.rs`, `crates/hier_config_ui/tests/ui_ssr.rs` |
| `client_js_error` | Uncaught `window.onerror`, `unhandledrejection`, non-OK `fetch()` in Studio UI | `crates/hier_config_ui/src/assets.rs` (`STUDIO_JS`), `views.rs` | `crates/hier_config_ui/tests/ui_ssr.rs` |
| `question_error` | Unknown question slug, invalid node filter, malformed params, question panic/error | `crates/hier_config_server/src/questions.rs`, `crates/hier_config_questions/src/` | `crates/hier_config_server/tests/server_integration.rs`, `crates/hier_config_questions/tests/` |
| `parse_warning` | Empty dataset directory, unsupported translation platform, unparseable config | `crates/hier_config_server/src/datasets.rs`, `crates/hier_config_codecs/src/platforms/` | `crates/hier_config_server/tests/server_integration.rs`, `crates/hier_config_codecs/tests/` |
| `residual_hotspot` | Unmodeled Ring 3 `ResidualConfig` lines or `conditional`/`unverifiable` epistemic verdict | `crates/hier_config_codecs/src/platforms/`, `.claude/skills/hier-config-codec-gap-audit/SKILL.md` | `crates/hier_config_codecs/tests/integration/` |
| `slow_request` | Uncached graph/relationships/assertions recomputation, eager large-fleet hydration | `crates/hier_config_server/src/service.rs`, `registry.rs`, `crates/hier_config_viz/src/` | `crates/hier_config_server/tests/diagnostics_capture.rs`, benchmarks |
| `server_warning` | Non-fatal server fallback or degraded state | `crates/hier_config_server/src/service.rs`, `http.rs` | `crates/hier_config_server/tests/server_integration.rs` |

For `residual_hotspot` groups, hand off to `.claude/skills/hier-config-codec-gap-audit/SKILL.md` to route the residual command family into Ring 1a, Ring 1b, or Ring 2 with bidirectional reversibility tests.

## Step 3: Reproduce With a Failing Test First (TDD)

For each top-ranked fingerprint:

1. Construct a minimal synthetic reproduction (never real secrets or customer IPs) using `tower::ServiceExt::oneshot` against `build_router` / `build_app_router` or a unit test in the owning crate.
2. Confirm the test fails for the exact same reason observed in `sample_message` / `sample_context`.
3. Implement the minimal fix in the owning entrypoint.
4. Confirm the new test passes and no existing tests regress.

## Step 4: Verify Quality Gates & Re-Run Clean Capture

Run the native gates for the touched crates:

```bash
git diff --exit-code crates/hier_config_core
cargo fmt --check
cargo clippy --locked -p hier_config_server -p hier_config_ui --all-targets -- -D warnings
cargo test --locked -p hier_config_server -p hier_config_ui
```

Then clear the live diagnostics buffer and replay the user workflow to verify the fixed fingerprint no longer recurs:

```bash
curl -s -X POST http://127.0.0.1:8080/api/v1/diagnostics/clear
# ... replay the failing route / UI interaction ...
curl -s http://127.0.0.1:8080/api/v1/diagnostics/bundle | jq '{total_events, unique_fingerprints, groups: [.groups[] | {rank, fingerprint, count, category, sample_message}]}'
```

Report the before/after Pareto counts, the fixed fingerprints, and the verification commands run.
