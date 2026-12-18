# Hardware & Cloud Lab-Validation Scenarios (`Schema v1`)

This directory contains a curated 32-scenario multi-vendor NOS and AWS cloud
validation suite deterministically converted from
[`batfish/lab-validation`](https://github.com/batfish/lab-validation)
(`Apache-2.0`) via [`scripts/convert_lab_validation.py`](../../../scripts/convert_lab_validation.py).

## What Each Scenario Validates

Every scenario uses the unified `DeclarativeScenario` (`schema_version: 1`)
format and is automatically discovered and executed by
`crates/hier_config_questions/tests/declarative_scenarios` in both reference
(`LoweringMode::Full` + eager convergence) and fast/lazy
(`LoweringMode::ActiveOnly` + `lazy_fibs`) modes:

- **Device configurations & L1/ISP/Cloud topology** (`devices`, `layer1_edges`,
  `hosts`, `isp_configuration`, `cloud.aws_json`).
- **Captured live-device CLI `show` outputs** (`devices[*].cli_outputs`) for
  direct inspection alongside the scenario.
- **Ground-truth RIB & BGP assertions** (`checks` for `routes` and `bgp_rib`)
  parsed from captured Arista EOS, Juniper Junos, Cisco IOS / IOS-XE / IOS-XR /
  NX-OS, FRR / Cumulus / SONiC, FortiOS, Check Point Gaia, Palo Alto PAN-OS,
  Aruba AOS-CX, and Nokia SR-OS `show` outputs.
- **Live bidirectional connectivity probes** (`connectivity_probes`) parsed from
  real `ping`, `nmap`, and `connectivity.yaml` captures and verified with
  stateful `BidirectionalTracerouteQuestion`.
- **Provenance & sickbay metadata** (`provenance.sickbay` and `manifest.json`).

## Regenerating

```bash
uv run --no-sync python scripts/convert_lab_validation.py \
  --snapshots-dir .cache/lab-validation/snapshots \
  --output-dir testdata/scenarios/lab_validation \
  --curated-only \
  --write-manifest \
  --upstream-commit acb8810f801566abf1c81cfabceb293112a9e328
```
