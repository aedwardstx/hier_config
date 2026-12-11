# Offline Batfish Smoke Testrigs

This directory contains compact, self-contained Batfish-format smoke testrigs
used by `crates/hier_config_batfish_compat` for offline `cargo test` execution
and by `scripts/extract_batfish_specs.py` for canonical spec extraction.

## Provenance & Addressing Hygiene

- **Format & Provenance:** Snapshot directory layouts (`configs/`,
  `batfish/layer1_topology.json`, `hosts/*.json`) and declarative question /
  reference answer pairs (`questions/*.json` + `questions/*.ref`) follow the
  upstream [Batfish](https://github.com/batfish/batfish) conventions (Apache
  License 2.0). See [NOTICE](NOTICE) for attribution details.
- **Address Space Hygiene:** Every IPv4 address in this directory uses
  [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737) documentation prefixes
  (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and every IPv6 address
  uses [RFC 3849](https://www.rfc-editor.org/rfc/rfc3849) documentation
  prefixes (`2001:db8::/32`).
- **Synthetic Credentials Only:** No real passwords, SNMP communities, MD5
  keys, or production identifiers appear in any fixture. Any credential-like
  fields, if present, use obviously synthetic placeholder tokens.

## Smoke Testrigs

| Testrig | Vendors / Features | Questions & Reference Answers |
|---|---|---|
| `static_l3_ios_eos_junos/` | Cisco IOS (`r1-ios`), Arista EOS (`r2-eos`), Juniper Junos (`r3-junos`), `batfish/layer1_topology.json`, `hosts/host1.json`, `hosts/host2.json`, static IPv4/IPv6 routes, ECMP/transit forwarding | `traceroute`, `reachability`, `routes`, `edges` |
| `acl_shadowing_ios/` | Cisco IOS (`fw1-ios`) with standard IPv4 ACL, extended IPv4 ACL, and IPv6 ACL containing shadowed/unreachable lines | `testFilters`, `filterLineReachability` |
| `vlan_lag_vrf/` | Arista EOS (`sw1-eos`) and Cisco IOS (`r1-ios`, `r2-ios`) exercising L2 access/trunk VLANs, Port-Channel/LAG bundling, L3 SVIs, and VRF isolation (`BLUE` vs `RED`) | `edges`, `routes`, `reachability`, `traceroute` |

## Extracting Canonical Test Specs

Run the stdlib-only CLI extractor to convert Batfish declarative
`questions/*.json` + `.ref` directories (or curated JUnit / `pybatfish` test
files) into canonical JSON specs for `hier_config_batfish_compat`:

```bash
python3 scripts/extract_batfish_specs.py \
  --testrigs-root testdata/batfish \
  --output /tmp/batfish_specs.json
```
