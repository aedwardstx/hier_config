# Hierarchical Configuration

Hierarchical Configuration, also known as `hier_config`, is a Python library designed to query and compare network devices configurations. Among other capabilities, it can compare the running config to an intended configuration to determine the commands necessary to bring a device into compliance with its intended configuration.

Hierarchical Configuration has been used extensively on:

- [x] Cisco IOS
- [x] Cisco IOSXR
- [x] Cisco NXOS
- [x] Arista EOS
- [x] Fortinet FortiOS
- [x] HP Procurve (Aruba AOSS)
- [x] HP Comware5 / H3C
- [x] Huawei VRP

In addition to the Cisco-style syntax, hier_config offers experimental support for Juniper-style configurations using set and delete commands. This allows users to remediate Junos configurations in native syntax. However, please note that Juniper syntax support is still in an experimental phase and has not been tested extensively. Use with caution in production environments.

- [x] Juniper JunOS
- [x] Nokia SRL (Service Router Linux)
- [x] Ruckus/Brocade FastIron (ICX)
- [x] VyOS

Newer drivers start life as **experimental** until they have seen wider production use — currently Aruba AOS-CX joins the list above in that status. See [Supported Platforms](https://hier-config.readthedocs.io/en/latest/admin/platforms/) for the authoritative per-platform status.

Hier Config is compatible with any NOS that utilizes a structured CLI syntax similar to Cisco IOS or Junos OS.

The code documentation can be found at: [Hier Config documentation](https://hier-config.readthedocs.io/en/latest/).

## Why hier_config?

Network devices continuously drift from their intended state — VLANs appear, ACL entries change, BGP timers shift.  hier_config solves this by parsing configuration text into a hierarchical tree and performing deterministic, line-level diffs that respect the vendor's own syntax rules.  Rather than string-matching raw text, it understands the structure of commands so that remediation output is minimal, ordered, and safe to apply.

## Highlights

- Predict the device state before deploying with [`future()`](https://hier-config.readthedocs.io/en/latest/user/future-config/) — and audit ambiguous negation resolution explicitly with `future_with_report()`.
- Build remediation workflows with deterministic diffs across [Cisco-style](https://hier-config.readthedocs.io/en/latest/admin/platforms/) and [Junos-style](https://hier-config.readthedocs.io/en/latest/user/set-style-platforms/) configuration syntaxes.
- Ingest and render structured configs: [JSON and XML loading](https://hier-config.readthedocs.io/en/latest/user/loading-configs/), NETCONF `edit-config` payloads, and gNMI-style JSON remediation.
- Tag remediation lines and filter output with [tag-based rules](https://hier-config.readthedocs.io/en/latest/user/tags/) for phased or conditional deployment.
- Extend the pipeline with [`RemediationPlugin` transforms](https://hier-config.readthedocs.io/en/latest/user/remediation-workflows/) and register [custom platform drivers](https://hier-config.readthedocs.io/en/latest/admin/custom-drivers/) at runtime.
- Aggregate and analyse changes across a fleet with [RemediationReporter](https://hier-config.readthedocs.io/en/latest/user/remediation-reporting/).
- Render structured, typed interface data with the [Config View](https://hier-config.readthedocs.io/en/latest/user/config-views/) abstraction.

See the [Architecture Overview](https://hier-config.readthedocs.io/en/latest/dev/architecture/) for how the tree, driver, and workflow layers fit together.

## Installation

### PIP

```shell
pip install hier-config
```

The Quick Start below uses the v4 API. To stay on v3, install `'hier-config<4'`.

## Quick Start

### Step 1: Import Required Classes

```python
from hier_config import WorkflowRemediation, HConfig, Platform
from hier_config.utils import read_text_from_file
```

### Step 2: Load Configurations

Load the running and intended configurations as strings:

```python
running_config_text = read_text_from_file("./tests/fixtures/running_config.conf")
generated_config_text = read_text_from_file("./tests/fixtures/generated_config.conf")
```

### Step 3: Create HConfig Objects

Specify the device platform (e.g., `Platform.CISCO_IOS`):

```python
running_config = HConfig.from_text(Platform.CISCO_IOS, running_config_text)
generated_config = HConfig.from_text(Platform.CISCO_IOS, generated_config_text)
```

### Step 4: Initialize WorkflowRemediation

Compare configurations and generate remediation steps:

```python
workflow = WorkflowRemediation(running_config, generated_config)

print("Remediation Configuration:")
print(workflow.remediation_config)
```

This guide gets you started with Hier Config in minutes! For more details, visit [Hier Config Documentation Site](https://hier-config.readthedocs.io/en/latest/).

## Experimental: Vendor-Neutral Topology, Verification, Compliance & Studio UI

> **Experimental:** The capabilities below live under the `hier_config.experimental` Python namespace and its backing pure-Rust crates (`hcfg` / `hier-config` CLI, REST/OpenAPI + MCP server, and Studio UI). APIs, schemas, and query columns are actively evolving and may change between minor releases.

Beyond single-device remediation, `hier_config` v4 includes an offline, pure-Rust network modeling, verification, and compliance engine so you can analyze what a configuration change will do to routing, firewall enforcement, NAT, and end-to-end reachability across an entire fleet before deploying it:

- **Three-Ring Vendor-Neutral IR & Multi-Vendor Codecs:** Lower raw vendor configurations into a lossless bidirectional IR (`NeutralConfig`, `VendorExtension`, `ResidualConfig`) across 14+ built-in platforms, extended vendor/firewall/load-balancer codecs, and public cloud (`AWS`, `Azure`, `GCP`) — supporting exact same-vendor round-tripping, semantic diffs, layered intent merges, and fail-closed cross-vendor rendering.
- **Automated Topology Synthesis & Dataplane Verification:** Synthesize L1/L2/STP, LAG/MLAG, HSRP/VRRP, L3, VXLAN/EVPN, MPLS (`LDP`, `SR-MPLS`, `RSVP-TE`, `TI-LFA`), SRv6 (`uSID`), Multicast (`PIM`, `NG-MVPN`, `BIER`), NAT, and PBR topologies. Verify forwarding with concrete hop-by-hop ECMP traceroute, a 336-bit ROBDD/FDD symbolic all-packets reachability engine, and pure-Rust symbolic route-policy analysis.
- **120+ Verification Questions, Policy-as-Code Assertions & Auditors:** Run tabular queries and declarative `NetworkAuditSuite` assertions (exportable to JSON, SARIF v2.1.0, and JUnit XML) backed by demand-driven `LazySnapshot` hydration and content-addressed `.hier_index` sidecars for 5,000+ device fleets. Includes Neutral Model ↔ Source CLI provenance citations, DHCP and management-service reachability checks, cryptographic posture & X.509 certificate auditing, and privacy-safe `ResidualAgentBundle` diagnostics.
- **Closed-Loop Compliance & Safe Prune:** Verify changes end-to-end with the Semantic Compliance Diamond (`running`, `future`, `intended`, `post_rollback`), stepwise `S_0..S_k` intermediate trajectory hazard checks, tag-domain confinement contracts, and topological safe reordering (`hcfg compliance`). Decommission dead configuration (unused structures, shadowed ACL rules, orphan VLANs) with equivalence-proven **Safe Prune** (`hcfg prune`) that emits minimal vendor remediation and rollback CLI.
- **Offline Credential Redaction & Keyed AEAD Encryption:** Protect sensitive configs before sharing, indexing, or running AI workflows with equality-preserving `$HC_HMAC$` redaction, authenticated `$HC_ENC$` encryption/decryption, and CI secret scanning (`hcfg redact`, `hcfg encrypt`, `hcfg decrypt`, `hcfg scan-secrets`) consistently across the CLI, REST API, MCP server, and Python `hier_config.experimental`.
- **Pure-Rust CLI (`hcfg` / `hier-config`), REST/OpenAPI + MCP Server & Interactive Studio UI:** Run zero-Python-runtime workflows from the terminal, expose OpenAPI 3.1 REST and Model Context Protocol (MCP) tools for CI and AI agents, or explore topologies, provenance, and reachability visually in the embedded Studio UI.

### Experimental Quick Start (CLI, Server & Studio UI)

```shell
# Build the pure-Rust CLI (produces `hcfg` and `hier-config`)
cargo build --release --locked -p hier_config_cli

# Run semantic compliance, equivalence-proven Safe Prune, or dataplane verification
hcfg compliance --running running.cfg --intended intended.cfg -p cisco_ios --stepwise --reorder
hcfg prune ./snapshots/fabric --categories unused_structures,shadowed_rules --emit-remediation
hcfg trace -s ./snapshots/fabric --src leaf1:Ethernet1 --dst 10.20.30.40 --dport 443 --proto tcp

# Start the embedded REST/OpenAPI + MCP server (or stdio MCP for local IDEs)
hcfg serve --snapshot ./snapshots/fabric --listen 127.0.0.1:8080 --enable-mcp
hcfg mcp --snapshot ./snapshots/fabric --read-only

# Launch the interactive Studio UI (Reachability Studio, Topology Canvas, 3-Pane Provenance Explorer)
cargo run --profile dev-release --locked -p hier_config_ui --bin hier-config-ui -- \
  --examples-dir examples --scenarios-dir testdata/scenarios --enable-mcp
```

Explore the full experimental documentation:

- [Experimental Overview](https://hier-config.readthedocs.io/en/latest/experimental/)
- [Pure-Rust CLI Reference (`hcfg` / `hier-config`)](https://hier-config.readthedocs.io/en/latest/user/cli/)
- [Use Cases & Cookbook](https://hier-config.readthedocs.io/en/latest/experimental/use-cases/)
- [Service, Studio UI & MCP](https://hier-config.readthedocs.io/en/latest/experimental/service-ui-and-mcp/)
