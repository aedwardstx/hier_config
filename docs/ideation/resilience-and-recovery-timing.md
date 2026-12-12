# Resilience, Shared-Fate Min-Cuts, Recovery-Time Chains & Availability Economics

Connectivity in a healthy network is only half the story. Enterprise outages most often happen **during failures**—when a single fiber cut, line-card reset, or firewall failover exposes hidden shared fate, asymmetric return paths, unmonitored static routes, or slow protocol convergence.

---

## 1. Exact Min-Cut Failure Analysis (ARC-Style)

Inspired by **ARC (Abstract Representation for Control Planes)**, compile the control-plane forwarding graph into a weighted failure-analysis model that computes a concrete **`failures-to-outage` ($k$-fault tolerance)** score for every critical business flow:

- **Link, Node, and Protocol Cuts:** Compute the minimum set of physical links, routers, or BGP/OSPF sessions whose simultaneous failure disconnects source $S$ from destination $D$.
- **Zero-Redundancy Alerts:** Automatically flag any critical flow with `min_cut <= 1` (`single point of failure`), distinguishing intentional single-homed access endpoints from unintended core/WAN bottlenecks.

---

## 2. Hidden Shared-Fate Risk Groups (SRLGs)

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
3. **BGP Persistent Oscillation & Wedgies (RFC 4264):**
   - Analyze BGP route-policy preference cycles and backup-link local-preference traps to detect **BGP wedgies** (topologies that fail over cleanly on link loss, but remain stuck on the suboptimal backup path after the primary link recovers) and persistent route oscillation.

---

## 4. End-to-End Recovery-Time Chain & SLO Verification

Binary "converges vs. disconnects" checks miss brownouts caused by slow failover. Model the **bounded end-to-end recovery time** for every critical flow as the sum of three deterministic stages:

```text
Total Recovery Time (ms) =
    Detection Latency       (BFD min_rx * multiplier, OSPF/IS-IS dead timer,
                             BGP hold timer, LACP fast/slow, HA heartbeat)
  + Propagation Latency     (SPF initial/hold throttle, BGP MRAI,
                             Route Reflector hop count, TI-LFA / BGP PIC bypass)
  + FIB Programming Latency (Platform-calibrated prefix-scale programming budget)
```

- **Per-Service Recovery SLOs:** Declare recovery budgets alongside reachability invariants (e.g., *"Payment & voice flows must recover in `< 1,000 ms` under any single WAN or spine failure"*).
- **Actionable Bottleneck Diagnosis & Fix Synthesis:** When a service violates its Recovery SLO, the engine names the exact bottleneck (e.g., *"OSPF dead-interval `40,000 ms` on `edge-1:Gi0/1` without BFD"*) and synthesizes a verified `NeutralConfig` fix (enabling BFD `300 ms × 3` or tuning timers), rendering vendor CLI remediation via `hier_config`.
- **Empirical Calibration:** Calibrate per-platform propagation and FIB programming constants against real **BMP / syslog failover timestamps** and automated **Containerlab failover experiments**.

---

## 5. Predictive Optics Telemetry, Live Redundancy Budgets & Availability Economics

Combining structural resilience modeling with live operational telemetry turns static planning into proactive operations:

1. **Predictive Optics Warnings:** Ingest interface optical DOM metrics (Rx/Tx power drift, pre-FEC BER trends, CRC errors). When a degraded optic sits on a link whose loss drops a site's `min_cut` from `2` to `1` (or `1` to `0`), fire a predictive warning: *"Redundancy will be lost if `core-1:Et1/4` fails."*
2. **Live Redundancy Budget:** Continuously subtract currently down/degraded links and active maintenance windows from each site's baseline min-cut graph to surface a real-time dashboard: *"Site `branch-042` is currently 1 failure away from total outage."*
3. **Availability Economics:** Multiply each site's exact min-cut structure by historical circuit/hardware failure rates ($\lambda$) and mean time to repair ($\text{MTTR}$) to compute **expected annual downtime minutes per site**. This gives infrastructure leaders an objective **"downtime avoided per dollar"** ranking for secondary circuits, cellular/5G failover, or hardware refresh investments.

---

## 6. Additional Enhancements in the Same Spirit

- **Maintenance-Aware Effective Min-Cut:** Automatically incorporate scheduled maintenance windows into the live redundancy budget so change approvers cannot inadvertently approve two overlapping changes that jointly reduce a critical path's `min_cut` to `0`.
- **Post-Failover Capacity & Congestion Headroom:** Annotate L1/L3 links with interface speeds and peak observed utilization so post-failure simulations flag backup paths that preserve L3 reachability but would immediately oversubscribe (`> 100%` utilization) under failover traffic load.
