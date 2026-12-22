# Safe Changes, Cryptographic Receipts, Maintenance Windows & Agent Gating

Most network outages are self-inflicted during planned changes. A fast, deterministic verification engine enables shifting from manual peer review to **cryptographically gated, step-verified, and agent-safe change execution**.

---

## 1. Cryptographic Verification Receipts

Treat every verified network change like a signed build artifact:

```json
{
  "receipt_version": 1,
  "base_snapshot_hash": "blake3:8f41c2...a910",
  "change_diff_hash": "blake3:3d09e1...4b77",
  "audit_suite_hash": "blake3:77c12a...01ef",
  "verdict": "PROVEN",
  "unknowns_count": 0,
  "declared_impact_satisfied": true,
  "redundancy_delta": {"min_cut_before": 2, "min_cut_after": 2},
  "expires_at": "2026-12-13T04:00:00Z",
  "signature": "ed25519:..."
}
```

- **Hard Push-Time Enforcement:** Configuration push tools (Ansible, Nornir, Terraform apply, NETCONF/gNMI deployers) **refuse to execute** without a valid, unexpired receipt whose `base_snapshot_hash` matches the **live pre-change backup** taken immediately before the window.
- **Zero TOCTOU (Time-of-Check to Time-of-Use) Drift:** If someone made an emergency manual CLI edit between PR approval and the maintenance window, the live backup hash no longer matches `base_snapshot_hash`, forcing an automatic re-verification before pushing.

---

## 2. Multi-Step Transition Verification & Safe Ordering (Snowcap-Style)

Verifying only the *initial* state $S_0$ and the *final* state $S_n$ is insufficient: a multi-device BGP, OSPF, or firewall migration that is clean at $S_0$ and $S_n$ can still trigger **transient forwarding loops, asymmetric drops, or blackholes** at intermediate step $S_k$.

- **Intermediate-State Simulation:** For a change spanning devices $\{d_1, d_2, \dots, d_n\}$, evaluate `NetworkAuditSuite` and loop-freedom checks across **every intermediate state** $S_0 \to S_1 \to \dots \to S_n$.
- **Safe Ordering Synthesis (Snowcap-style):** When the naive order violates an invariant at step $S_k$, search over valid partial orders (and optional temporary bridge rules, such as adding a permissive firewall rule before shifting routes and removing the old rule last) to synthesize a **guaranteed safe execution sequence**.

---

## 3. Maintenance Operation Plans (MOPs), Post-Checks & Redundancy Burn

1. **Declared Impact Contracts:** Every MOP declares its expected blast radius in machine-readable form (e.g., *"Zero loss for payment flows; at most one redundant spine link drained; `198.51.100.0/24` TCP/443 unaffected"*). If `differential_reachability` computes **any** impact outside the declared contract, the change is blocked automatically.
2. **Model-Predicted Per-Step Post-Checks:** For every step $S_k$ in the MOP, the engine emits the exact expected operational state (`expected BGP peers`, `expected FIB next-hops`, `expected interface oper-state`). During execution, the runner queries live devices after step $S_k$; **any mismatch triggers an automatic halt and executes the pre-computed `hier_config` rollback**.
3. **Maintenance Window Redundancy Accounting:** Every MOP report explicitly quantifies the **redundancy budget consumed** during the window (e.g., *"During steps 2–4, Site B drops from `min_cut=2` to `min_cut=1` for ~12 minutes"*), giving change advisory boards objective risk visibility.

---

## 4. Live Operational State for In-Maintenance Awareness

Static configurations often claim a site is dual-homed (`min_cut == 2`) when, in reality, the backup link is currently degraded, taking CRC errors, or flapping. Maintenance execution must fuse **current operational state** into the baseline snapshot before—and between—every MOP step:

| Operational Signal | Pre-Step & Inter-Step Gate Behavior |
|---|---|
| **Interface Admin / Oper State** | Override `enabled` in `NetworkSnapshot` with live oper-status; if a peer uplink is actually `down/down` or `err-disabled`, `min_cut` is already `1` → **abort draining the primary**. |
| **Live Packet Loss & Error Rates** | Annotate links with 5-minute loss %, FCS/CRC rate, and output queue drops; treat any link exceeding loss/error thresholds (e.g. `loss > 0.1%`) as degraded/unavailable for carrying failover load. |
| **Recent Stability & Flap History** | Ingest `last_flapped`, 24-hour link/BGP/OSPF flap counts, and device uptime. Refuse to shift production traffic onto a backup path whose BGP session or carrier circuit flapped within the stability cool-down window (e.g. `< 60 minutes`). |
| **Active QoS / Bandwidth Headroom** | Verify via live utilization telemetry + [QoS Contention Modeling](resilience-and-recovery-timing.md) that the surviving path can absorb `100%` of current live traffic without clipping critical queues. |

---

## 5. NOS Upgrade & Traffic-Drain Process Modeling

Device OS upgrades and hardware replacements are multi-step state machines—not single config diffs. Model the full **Drain → Upgrade/Reload → Verify → Undrain** lifecycle explicitly:

1. **Graceful Traffic Drain Verification (`Step 1`):**
   - Model vendor drain primitives (`system-mode maintenance` on EOS/NX-OS, OSPF `max-metric router-lsa`, IS-IS `set-overload-bit`, BGP `graceful-shutdown` community `65535:0` + local-pref `0`).
   - Prove via `differential_reachability` and QoS contention that draining `switch-a` shifts **100% of transit flows cleanly** onto `switch-b` with zero blackholes and sufficient bandwidth headroom *before* rebooting `switch-a`.
2. **Reboot / ISSU Outage Window Simulation (`Step 2`):**
   - Model the device completely removed from L1/L2/L3 (cold reload) or control-plane frozen with forwarding plane active (ISSU / Non-Stop Forwarding), including **MLAG / vPC orphan-port impact** and **STP topology change** behavior.
3. **Post-Upgrade Parity & Convergence Gate (`Step 3`):**
   - Before undraining `switch-a` (and **before moving on to upgrade `switch-b`**!), diff `switch-a`'s post-upgrade config, LLDP neighbors, MLAG state, and RIB route counts against its pre-upgrade baseline—catching silent NOS syntax deprecations or behavior changes introduced by the new OS version.
4. **Undrain & Symmetry Restoration (`Step 4`):**
   - Verify clean ECMP restoration and zero BGP wedgies once maintenance mode is removed.

---

## 6. Agent-Assisted Maintenance Window Authoring & Mandatory Step Gating

When engineers use AI assistants to draft Maintenance Operation Plans (MOPs), change tickets, or Ansible/Nornir playbooks, enforce a strict **"Every Step Through the Twin" Contract** via `AGENTS.md` instructions, reusable agent skills, and `hier-config-mcp`:

1. **Mandatory Agent Authoring Protocol (Skill / Rule Contract):**
   - Any skill that generates a MOP or change plan (`create-mop`, `plan-upgrade`, `deliver-network-change`) **must**:
     1. Pull the latest redacted fact bundle (`configs` + `LLDP` + `interface_state` + recent stability events).
     2. Represent the proposed procedure as an ordered list of atomic steps $[S_1, S_2, \dots, S_k]$ AND explicit rollback steps $[R_k, \dots, R_1]$.
     3. Execute `simulate_mop_sequence([S_0, S_1, ..., S_k])` in `hier-config-mcp`, verifying **every intermediate state** AND **every rollback transition** against `NetworkAuditSuite`, loop freedom, Recovery SLOs, and QoS headroom.
     4. Attach the machine-generated per-step blast-radius table, redundancy-burn timeline, expected CLI post-check assertions, and cryptographic Verification Receipt ID directly to the MOP artifact.
2. **Hard Refusal on Unverified Steps:**
   - The MCP server and CI linter reject any MOP markdown/YAML document containing CLI/API change blocks that lack a corresponding verified step hash—preventing an LLM from "helpfully" inserting an untested manual command at the last minute.

---

## 7. Agent Enforcement Architecture: MCP, Skills & Hooks

AI coding and NetDevOps agents excel at drafting configs, decomposing tickets, and explaining diffs—but **an LLM must never be trusted to assert network facts** (such as *"this ACL won't block traffic"* or *"BGP will still converge"*).

- **Counterexample-Guided Synthesis Loop:**
  ```text
  LLM / Agent proposes NeutralConfig or CLI edit
        │
        ▼
  hier_config Rust engine evaluates in <100 ms on an ephemeral branch
        │
        ├── PASS  ──► Emit signed Verification Receipt
        │
        └── FAIL  ──► Return exact concrete Flow witness + hop-by-hop Trace
                      (e.g., "192.0.2.10 -> 198.51.100.10:443 denied at fw1 term 40")
                      ──► Agent refines proposal and re-verifies
  ```
- **Separation of Guidance vs. Enforcement:**
  - **Skills / Prompts** teach the agent *how* to use the verification tools and write idiomatic configs.
  - **MCP Tools (`hier-config-mcp`) + Pre-Push Hooks** enforce the invariant unconditionally: even if an agent hallucinates or skips a check, the deployment hook rejects any push lacking a matching signed receipt.
- **Earned Autonomy Per Change Class:** Track historical prediction accuracy (`model_predicted_post_check == live_post_check`) per change class (e.g., *access-port VLAN move*, *prefix-list addition*, *BGP peer drain*, *firewall rule tightening*). Unlock higher autonomy tiers—from advisory → human-approved → automated maintenance execution → **bounded self-healing strictly inside the proven envelope**—only when a change class meets an empirical accuracy threshold.

---

## 8. Network Bisect Over the Snapshot DAG

Borrowing `git bisect` for network operations:

- Given a failing invariant (e.g., *"Site A can no longer reach Service Z"* or *"BGP route `198.51.100.0/24` disappeared"*), run binary search over the `BLAKE3` snapshot commit DAG between the last known-good commit and `HEAD` in `O(log N)` evaluations—pinpointing the exact config backup, IaC merge, or BMP routing event that introduced the regression in seconds.

---

## 9. Additional Enhancements in the Same Spirit

- **Canary Cohort Selection:** Before rolling a fleet-wide template change across hundreds of sites, rank candidate canary sites by **(lowest blast radius × highest structural representativeness)** using site symmetry clustering so the first canary maximizes signal while minimizing customer risk.
- **Automated Post-Incident Drift Backporting:** When on-call engineers apply emergency CLI fixes during an incident, diff the post-incident `production` backup against `intended/composite`, verify the emergency fix's reachability impact, and synthesize a clean IaC pull request to reconcile drift without regressing production.
