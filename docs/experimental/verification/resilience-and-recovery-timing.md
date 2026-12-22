# Resilience, Shared-Fate Min-Cuts, Recovery-Time Chains & Availability Economics

Connectivity in a healthy network is only half the story. Enterprise outages most often happen **during failures**—when a single fiber cut, line-card reset, or firewall failover exposes hidden shared fate, asymmetric return paths, unmonitored static routes, or slow protocol convergence.

---

## 1. Exact Min-Cut Failure Analysis (ARC-Style)

Inspired by **ARC (Abstract Representation for Control Planes)**, compile the control-plane forwarding graph into a weighted failure-analysis model that computes a concrete **`failures-to-outage` ($k$-fault tolerance)** score for every critical business flow:

- **Link, Node, and Protocol Cuts:** Compute the minimum set of physical links, routers, or BGP/OSPF sessions whose simultaneous failure disconnects source $S$ from destination $D$.
- **Zero-Redundancy Alerts:** Automatically flag any critical flow with `min_cut <= 1` (`single point of failure`), distinguishing intentional single-homed access endpoints from unintended core/WAN bottlenecks.
- **Automated Zero-Config Resiliency Scanner (`find_resiliency_issues()`):** Without requiring the user to write custom queries first, sweep the entire snapshot automatically to surface structural resiliency anti-patterns ranked by blast radius:
  - Single-homed core/distribution/WAN links (`min_cut == 1` between non-access tiers).
  - MLAG / vPC orphan ports (dual-chassis switch pairs where critical servers or uplinks land on only one chassis, or `peer-link` lacks `peer-gateway` / keepalive separation).
  - HSRP / VRRP priority vs. STP root misalignment (causing L2 tromboning across inter-switch links).
  - Dual-homed eBGP sites whose inbound/outbound policies fail to fail over cleanly when one provider withdraws default or summary routes.
  - Missing BFD on high-timer routing sessions (`OSPF dead >= 40s`, `BGP hold >= 90s`).

---

## 2. Hidden Shared-Fate Risk Groups (SRLGs)

*(Tracked as **Wave 3 (`3.4A`)** in the [Master Prioritized Backlog](../roadmap/prioritized-master-backlog.md).)*

Two logically redundant links frequently share a hidden physical or operational dependency:

```text
Explicit SRLG Graph Dimensions
├── Hardware Fate    : Same chassis, same line card, same power supply/PDU
├── Transport Fate   : Shared conduit, shared last-mile local loop / carrier POP
├── Control Fate     : Single RADIUS / DNS / NTP / DHCP / SD-WAN controller
└── Hub / DC Fate    : Dual tunnels terminating on the same regional hub or DC
```

By collapsing all links/nodes sharing an SRLG tag into a single failure event during min-cut computation, the twin exposes *"false redundancy"* before an outage does—for example, two diverse-looking WAN circuits that both terminate on the same regional aggregation router or share a single last-mile carrier.

---

## 3. Subtle Post-Failure Dataplane Hazards

Even when an alternate physical path exists after a failure, three classes of configuration bugs silently drop traffic:

1. **Post-Failure Asymmetric Stateful Firewall Return Paths:**
   - Simulate every single-link and single-node failure and run `bidirectional_traceroute` on each post-failure topology.
   - Flag any flow where the forward path crosses `fw-a` while the post-failure return path shifts onto `fw-b` (without active session-state sync), causing stateful drop on return packets.
2. **Static Routes Without BFD or IP SLA Tracking:**
   - Detect static routes pointing at next-hops across L2 switches, tunnels, or carrier Ethernet handoffs where the local interface stays `up/up` during upstream failure—blackholing traffic because no `track` / BFD / IP SLA object withdraws the route.
3. **BGP Persistent Oscillation & Wedgies (RFC 4264) *(Wave 3 `3.4C`)*:**
   - Analyze BGP route-policy preference cycles and backup-link local-preference traps to detect **BGP wedgies** (topologies that fail over cleanly on link loss, but remain stuck on the suboptimal backup path after the primary link recovers) and persistent route oscillation.

---

## 4. End-to-End Recovery-Time Chain & SLO Verification

*(Tracked as **Wave 3 (`3.4B`)** in the [Master Prioritized Backlog](../roadmap/prioritized-master-backlog.md).)*

Binary "converges vs. disconnects" checks miss brownouts caused by slow failover. Model the **bounded end-to-end recovery time** for every critical flow as the sum of three deterministic stages:

```text
Total Recovery Time (ms) =
    Detection Latency       (BFD min_rx * multiplier, OSPF/IS-IS dead timer,
                             BGP hold timer, LACP fast/slow, HA heartbeat)
  + Propagation Latency     (SPF initial/hold throttle, BGP MRAI,
                             Route Reflector hop count, TI-LFA / BGP PIC bypass)
  + FIB Programming Latency (Platform-calibrated prefix-scale programming budget)
```

- **Exact Failure-Detection Timer Extraction:** Parse configured and platform-default timers across every protocol layer (`BFD min_rx * detect_mult`, `LACP fast 3s vs. slow 90s`, `OSPF/IS-IS hello/dead-interval`, `BGP keepalive/hold-time`, `HSRP/VRRP hellotime/holdtime`, `STP forward-delay`) so the engine distinguishes sub-second BFD links (`900 ms`) from unassisted BGP hold-timer blackholes (`180,000 ms`).
- **Declarative Recovery-Time Policies (`RecoverySloPolicy`):** Allow operators to declare policy budgets by traffic class or site tier:
  ```yaml
  recovery_policies:
    - name: payment-and-voice-failover
      src: "role=branch"
      dst: "198.51.100.0/24"
      dscp: [46, 26]
      max_detection_ms: 900
      max_recovery_ms: 2000
      failure_scope: single_link_or_node
  ```
- **Actionable Bottleneck Diagnosis & Fix Synthesis:** When a service violates its Recovery SLO, the engine names the exact bottleneck (e.g., *"OSPF dead-interval `40,000 ms` on `edge-1:Gi0/1` without BFD"*) and synthesizes a verified `NeutralConfig` fix (enabling BFD `300 ms × 3` or tuning timers), rendering vendor CLI remediation via `hier_config`.
- **Empirical Calibration:** Calibrate per-platform propagation and FIB programming constants against real **BMP / syslog failover timestamps** and automated **Containerlab failover experiments**.

---

## 5. Bandwidth-Aware Reachability & QoS-Aware Contention Under Load and Failure

Standard reachability is boolean (*can a 64-byte packet arrive?*). In production, a `10 Gbps` primary fiber failing over onto a `100 Mbps` backup circuit—or a 4-member LAG losing 2 links—passes boolean reachability while triggering catastrophic congestion drops.

### A. Capacity-Annotated Reachability (`min_bandwidth_bps`)
- Derive effective link and bundle capacity from `NeutralConfig` + operational facts: physical speed (`100M` / `1G` / `10G` / `100G`), active LACP member count (`min-links` threshold), interface `bandwidth` / `shape average` / `police` rate limits, and IPsec/GRE encapsulation overhead.
- Extend `reachability()` and `NetworkAuditSuite` with **capacity constraints**:
  - Single-path bottleneck capacity (`min_{e in path} effective_bps(e)`).
  - Aggregate ECMP / UCMP max-flow capacity between source and destination cohorts (`assert_can_reach(..., min_bandwidth_gbps=10.0)`).

### B. QoS-Aware Multi-Commodity Contention Under Load & $k$-Failure
Inspired by hyperscaler traffic-matrix twins (*Jingubang*-style), layer a **QoS-aware flow contention solver** over the converged FIB:

```text
Inputs:
  1. Traffic Demand Matrix D(src_site, dst_service, dscp_class) -> Mbps
     (seeded from NetFlow / IPFIX / sFlow / interface utilization p95)
  2. Device QoS Hierarchy per Egress Interface
     - Classification (DSCP / ACL / fwmark -> Traffic Class)
     - Strict Priority Queue (LLQ / PQ, policed ceiling)
     - Guaranteed-Bandwidth Queues (CBWFQ / HTB / WRR weights + shapers)
     - Scavenger / Default Queue (WRED / tail-drop thresholds)
  3. Failure Scenario Set F = { steady_state } ∪ { all single-link, single-node, & SRLG cuts }
```

For every failure scenario $f \in F$:
1. Re-converge OSPF/IS-IS/BGP/SD-WAN and split each demand $D$ across active ECMP/LAG next-hops.
2. Allocate link capacity per egress interface strictly according to its **modeled QoS scheduler** (servicing `EF` strict-priority up to its policer cap first, then `AF` minimum-bandwidth guarantees, then work-conserving excess sharing).
3. **Surface QoS & Capacity Hazards Automatically:**
   - *Priority-Queue Policer Clipping:* After failover, two voice/transaction streams merge onto one WAN link and exceed the `LLQ` `police 20%` cap—dropping critical packets even while `70%` of link bandwidth sits idle!
   - *Starvation / Missing Classification:* Unmarked or mis-remarked DSCP (`bleaching` across an MPLS/ISP handoff) drops critical traffic into `Best Effort`, where bulk backup traffic starves it during failover.
   - *LAG Member Asymmetry:* A 4×10G Port-Channel down to 2×10G oversubscribes `AF21` during peak branch/site sync windows.

---

## 6. Predictive Optics Telemetry, Live Redundancy Budgets & Availability Economics

Combining structural resilience modeling with live operational telemetry turns static planning into proactive operations:

1. **Predictive Optics Warnings:** Ingest interface optical DOM metrics (Rx/Tx power drift, pre-FEC BER trends, CRC errors). When a degraded optic sits on a link whose loss drops a site's `min_cut` from `2` to `1` (or `1` to `0`), fire a predictive warning: *"Redundancy will be lost if `core-1:Et1/4` fails."*
2. **Live Redundancy Budget:** Continuously subtract currently down/degraded links and active maintenance windows from each site's baseline min-cut graph to surface a real-time dashboard: *"Site `branch-042` is currently 1 failure away from total outage."*
3. **Availability Economics:** Multiply each site's exact min-cut structure by historical circuit/hardware failure rates ($\lambda$) and mean time to repair ($\text{MTTR}$) to compute **expected annual downtime minutes per site**. This gives infrastructure leaders an objective **"downtime avoided per dollar"** ranking for secondary circuits, cellular/5G failover, or hardware refresh investments.

---

## 7. Additional Enhancements in the Same Spirit

- **Maintenance-Aware Effective Min-Cut:** Automatically incorporate scheduled maintenance windows into the live redundancy budget so change approvers cannot inadvertently approve two overlapping changes that jointly reduce a critical path's `min_cut` to `0`.
