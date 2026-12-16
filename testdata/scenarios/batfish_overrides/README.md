# Batfish Scenario Overrides

This directory holds sidecar overlay files (`<name>.override.json`) applied deterministically by `scripts/convert_batfish_ref.py --overrides-dir testdata/scenarios/batfish_overrides` during Batfish `.ref` conversion.

## Purpose

Instead of hand-editing auto-generated scenarios in `../batfish_imported/`, record intentional `hier_config` divergences from upstream Batfish `.ref` expectations here. On every upstream Batfish re-import, `git diff testdata/scenarios/batfish_imported/` reflects only genuine upstream changes while local overrides are automatically re-applied.

## File Format

Each `<name>.override.json` file is a JSON object with:

- `reason` *(required, non-empty string)*: Why `hier_config` intentionally diverges from the upstream `.ref`.
- `batfish_issue` *(optional, string)*: Upstream Batfish issue reference (e.g. `"#10574"`).
- `merge_patch` *(optional, object)*: RFC 7396 JSON Merge Patch applied first.
- `patch` *(optional, array)*: RFC 6902 JSON Patch operations (`add`, `replace`, `remove`) applied after `merge_patch`.

```json
{
  "reason": "hier_config rejects BGP routes whose NEXT_HOP matches a local active interface IP (RFC 4271)",
  "batfish_issue": "#10574",
  "patch": [
    {
      "op": "replace",
      "path": "/checks/0/expect/min_rows",
      "value": 1
    }
  ]
}
```

When an override is applied, `scripts/convert_batfish_ref.py` records `provenance.override_applied` (`reason` and `batfish_issue`) in the generated scenario and sets `"override_applied": true` in `manifest.json`. The Rust declarative scenario runner (`crates/hier_config_questions/tests/declarative_scenarios.rs`) automatically skips `*.override.json` and `manifest.json` files.
