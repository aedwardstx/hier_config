# Batfish Imported Scenarios

This directory contains **100% auto-generated** declarative JSON scenarios converted from upstream Batfish testrigs and `.ref` files via `scripts/convert_batfish_ref.py`, along with a deterministic `manifest.json` pinning the upstream Batfish commit SHA and source `.ref` SHA-256 digests.

## Rules

- **Never hand-edit files in this directory.** Re-running `scripts/convert_batfish_ref.py` overwrites them deterministically.
- When `hier_config` intentionally diverges from an upstream Batfish `.ref` (for example, fixing an open Batfish bug), place a sidecar overlay file at `../batfish_overrides/<name>.override.json` and pass `--overrides-dir testdata/scenarios/batfish_overrides`.
- Pin upstream provenance by passing `--batfish-commit <sha> --write-manifest` so `manifest.json` records each converted scenario's relative path, source `.ref` SHA-256, and whether an override was applied.

## Example Invocation

```bash
uv run --no-sync python scripts/convert_batfish_ref.py \
  --testrig /path/to/batfish/tests/basic/testrig \
  --ref /path/to/batfish/tests/basic/routes.ref \
  --name basic_routes \
  --upstream-ref tests/basic/routes.ref \
  --overrides-dir testdata/scenarios/batfish_overrides \
  --batfish-commit <upstream-sha> \
  --write-manifest \
  --output testdata/scenarios/batfish_imported/basic_routes.json
```
