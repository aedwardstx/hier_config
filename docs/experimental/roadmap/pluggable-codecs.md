# User-Provided (Pluggable) Codecs

!!! note "Status: design notes, not scheduled"
    This page records the current thinking on letting users supply their own
    vendor codecs. Nothing here is committed work yet; it will be revisited
    and prioritised later.

## Motivation

The expected downstream consumers of the codec crates are not general library
users. They are operators who need a platform we do not ship (an in-house NOS,
an appliance with a niche CLI, or a vendor we have not modelled yet) and who
want to reuse parts of a public codec (tokenisers, ACL/object-group helpers,
interface-name normalisation) to build their own. The goal is to make that
possible without forking hier_config and without a compatibility shim layer
when the built-in codec crates are reorganised (for example, the planned
grouping by manufacturer).

## What exists today

| Piece | Location | Notes |
|---|---|---|
| `NeutralCodec` trait | `crates/hier_config_codecs/src/registry.rs` | `id()`, `capabilities()`, `lower_text()`, `emit_text()`; `Send + Sync`. |
| `PlatformId` | same | `BuiltIn(Platform)` or `Extended(Arc<str>)` (canonical `snake_case`). |
| `CodecRegistry` | same | `new()`, `with_builtins()`, `global()`, `register()` (replaces and returns any previous codec), `unregister()`, `get()`, `registered_ids()`. |
| Free functions | same | `register_neutral_codec()`, `unregister_neutral_codec()`, `registered_codec_ids()`, `device_from_text()`, `device_to_text()`. |
| Consumers | `hcfg` codec listing, Python `NeutralConfig`/`DeviceConfig` text round-trips | Python exposes `registered_codecs()` but cannot register a codec. |
| Test coverage | `MockCustomNosCodec` in `registry.rs` | Proves registration and round-trip through the registry. |

### Gaps

1. **Snapshot loading bypasses the registry.** `detect_platform_from_text()`
   returns a built-in `Platform`, so `hcfg`, `LazyNetworkSnapshot`, and the
   server can never select an `Extended` codec while loading a snapshot
   directory. An injected codec currently only works for single-device
   text round-trips.
2. **No platform hint for snapshots.** There is no per-file or per-directory
   way to say "this file is `acme_os`" (for example a sidecar or a
   `platforms.json` map), so detection is the only selector.
3. **Helper APIs are not a contract.** Reusable building blocks live in
   `hier_config_codec_common` and the vendor crates with no stability promise.
   Any internal refactor, including crate regrouping, would break a user codec.
4. **Global mutable state.** `CodecRegistry::global()` is process-wide. That is
   awkward for the server (multiple tenants or snapshots) and for parallel tests.
5. **No way to get a custom codec into the shipped binaries.** Rust has no
   stable ABI, so there is no safe `dlopen` plugin path.

## Recommendations

### 1. Keep `NeutralCodec` as the single extension point

Treat the trait, `PlatformId`, `CodecCapabilities`, `LoweringOptions`,
`RenderMode`, and `CodecError` as a semver-governed public API. Add new trait
methods only with default implementations so existing user codecs keep
compiling.

### 2. Publish a curated codec SDK instead of exposing every codec's internals

Create a small, documented module (for example `hier_config_codecs::sdk`, or
the existing `hier_config_codec_common` with an explicit stability policy)
that re-exports *only* the helpers we are willing to support: line tokenisers,
indentation/brace block parsers, interface-name normalisation, ACL and
object-group builders, and IR builders. Vendor crates use those helpers too,
so the SDK stays exercised. Everything else stays `pub(crate)`.

This is what makes regrouping codec crates free for downstream users: they
import from the SDK, never from `codecs_ios`, `codecs_junos`, and so on, so no
shim layer is needed when those crates move.

### 3. Wire the registry into snapshot loading

- Change detection to return `PlatformId` and consult registered codecs, each
  of which can optionally implement a `detect(&str) -> Option<Confidence>`
  default method.
- Accept an explicit mapping (`platforms.json` or a `platform:` field in
  scenario files) that overrides detection per device or glob.
- Precedence: explicit mapping, then a user-registered codec for the same
  `PlatformId` (overrides the built-in), then detection.

### 4. Prefer a scoped registry over the global one

Thread a `&CodecRegistry` (or `Arc<CodecRegistry>`) through snapshot builders,
with `CodecRegistry::global()` as the default. That allows per-snapshot or
per-tenant codec sets in the server and isolated registries in tests.

### 5. Delivery options, in order of preference

| Option | How it works | Trade-offs |
|---|---|---|
| **Pre-lowered neutral JSON** | The user converts their configs to `NeutralConfig` JSON (`"platform": "NEUTRAL"`) with any tool, in any language. Snapshots already accept it. | Zero new code. No emission back to vendor text unless they also write an emitter. |
| **Custom binary** | A small Rust crate depends on `hier_config_cli` (or `hier_config_server`), calls `register_neutral_codec()` at start-up, then delegates to the normal `main`. | Full speed and type safety. The user compiles their own binary. Needs a public `run()` entry point on the CLI and server crates. |
| **Out-of-process codec** | `hcfg` invokes an external command (`--codec acme_os=/path/to/acme-lower`) that reads vendor text on stdin and writes neutral JSON on stdout. | Language-agnostic and works with shipped binaries. Process-spawn overhead and a JSON contract to version. |
| **WASM component** | Load a `.wasm` codec through a WIT interface. | Sandboxed and ABI-stable, but adds a runtime dependency. Only worth it if there is real demand. |
| ~~Native `dlopen` plugins~~ | Load a `.so`/`.dylib` at runtime. | Rejected: no stable Rust ABI, and it is unsafe across compiler versions. |

Python registration (a `NeutralCodec` implemented in Python via PyO3) is
possible but would serialise lowering on the GIL. Defer it unless a Python
user asks for it.

### 6. Validation for user codecs

Give codec authors the same checks the built-in codecs get:

- a reusable round-trip test harness (lower, emit, lower, assert equal IR)
- residual-coverage reporting (see the `hier-config-codec-gap-audit` workflow)
- a declarative scenario format under `testdata/scenarios/` that they can point
  at their own codec

## Open questions

- Should a user codec be allowed to *replace* a built-in `PlatformId`, or only
  add `Extended` IDs? `register()` currently allows replacement.
- Is the SDK a module inside `hier_config_codecs` or a dedicated crate with its
  own version?
- Which out-of-process contract (stdin/stdout JSON versus a long-lived JSON-RPC
  worker) best fits large fleets?
