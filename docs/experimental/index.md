# Experimental: Vendor-Neutral Modeling, Topology & Verification

!!! warning "Experimental API"
    Everything documented under `docs/experimental/` corresponds to the
    `hier_config.experimental` Python namespace and its backing Rust crates
    (`hier_config_ir`, `hier_config_codecs`, `hier_config_topology`,
    `hier_config_dataplane`, `hier_config_cloud`, `hier_config_questions`).
    APIs, schemas, and query columns in this section are actively evolving and
    may change between minor releases.

    For the stable core configuration remediation library (`HConfig`,
    `WorkflowRemediation`, platform drivers, config views, v3 compatibility),
    see the [User Guide](../user/getting-started.md).

## Guides

- [Vendor-Neutral Configs](vendor-neutral-configs.md) — Bidirectional lowering
  (`NeutralConfig`), lossless same-vendor round-tripping via `ResidualConfig`,
  cross-vendor translation, and secret redaction.
- [Network Analysis](network-analysis.md) — Multi-device `NetworkSnapshot`
  topology synthesis, control-plane convergence, concrete/symbolic dataplane
  verification, FQDN/ISDB runtime resolutions, and `NetworkAuditSuite`.
- [Comparison with Batfish](batfish-comparison.md) — Feature, architecture, and
  benchmark comparison against Batfish.
- [Performance & Scale Benchmarks](benchmarks.md) — Empirical wall-time, RSS
  memory, and Batfish head-to-head scale benchmarks up to 5,000 devices.

## Architecture

- [System Architecture Overview](architecture/index.md)
- [Memory & Data Structures](architecture/memory-and-data-structures.md)
- [3-Layer Symbolic Engine](architecture/symbolic-engine-architecture.md)

## Verification & Operations

- [Dev Loop, Secrets, Facts & GitOps](verification/dev-loop-facts-secrets-and-gitops.md)
- [Trust, Fidelity & Oracles](verification/fidelity-and-oracles.md)
- [Identity, Policy & Compliance](verification/identity-policy-and-security.md)
- [Least-Privilege Policy Synthesis](verification/excess-reachability-and-policy-synthesis.md)
- [Resilience & Recovery Timing](verification/resilience-and-recovery-timing.md)
- [Safe Changes & Agent Gating](verification/safe-changes-and-agent-gating.md)
- [Scenario-Driven MC/DC Testing Plan](verification/mcdc-scenario-testing-plan.md)

## Roadmap & Future Designs

- [Roadmap Overview](roadmap/index.md)
- [Master Prioritized Backlog](roadmap/prioritized-master-backlog.md)
- [Priority 1 Implementation Roadmap](roadmap/priority-one-roadmap.md)
- [Remaining Batfish Parity Backlog](roadmap/batfish-remaining-parity-backlog.md)
