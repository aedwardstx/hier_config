//! Rust Showcase 2: Large Policy-as-JSON Fleet Audit (26 Rules).
//!
//! Loads `fleet_policy.json` directly into typed `NetworkAuditSuite` structs
//! via `serde_json`, evaluates all 26 rules against a 6-device multi-vendor
//! fabric (Cisco IOS, Arista EOS, Juniper Junos) plus a staged candidate change,
//! verifies Ring 1b management posture via `ManagementPostureQuestion`, and
//! prints both a structured terminal summary table and a machine-readable JSON
//! compliance report.
//!
//! Run with:
//! ```bash
//! cargo run --locked -p hier_config_questions --example policy_json_audit
//! ```

use std::time::Instant;

use hier_config_codecs::device_from_text;
use hier_config_dataplane::Dataplane;
use hier_config_ir::LoweringOptions;
use hier_config_questions::{AuditReport, ManagementPostureQuestion, NetworkAuditSuite};
use hier_config_topology::NetworkSnapshot;
use serde::{Deserialize, Serialize};

const POLICY_JSON: &str = include_str!("fleet_policy.json");

const LEAF_A_IOS: &str = "\
hostname leaf-a
!
ip ssh version 2
ntp server 192.0.2.123
logging host 192.0.2.51
!
ip access-list extended CORP_IN
 10 deny tcp any any eq 23
 20 permit ip any any
!
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
!
interface GigabitEthernet0/0
 ip address 10.0.1.1 255.255.255.252
 no shutdown
!
interface GigabitEthernet0/1
 ip address 10.0.2.1 255.255.255.252
 no shutdown
!
interface GigabitEthernet0/2
 ip address 10.10.1.1 255.255.255.0
 ip access-group CORP_IN in
 no shutdown
!
router ospf 1
 router-id 10.255.0.1
 network 10.0.1.0 0.0.0.3 area 0
 network 10.0.2.0 0.0.0.3 area 0
 network 10.10.1.0 0.0.0.255 area 0
 network 10.255.0.1 0.0.0.0 area 0
!
router bgp 65001
 bgp router-id 10.255.0.1
 neighbor 10.0.1.2 remote-as 65000
 neighbor 10.0.2.2 remote-as 65000
!
end
";

const LEAF_A_IOS_CANDIDATE: &str = "\
hostname leaf-a
!
ip ssh version 2
ntp server 192.0.2.123
ntp server 192.0.2.124
logging host 192.0.2.51
!
ip access-list extended CORP_IN
 10 deny tcp any any eq 23
 15 deny tcp any any eq 21
 20 permit ip any any
!
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
!
interface GigabitEthernet0/0
 ip address 10.0.1.1 255.255.255.252
 no shutdown
!
interface GigabitEthernet0/1
 ip address 10.0.2.1 255.255.255.252
 no shutdown
!
interface GigabitEthernet0/2
 ip address 10.10.1.1 255.255.255.0
 ip access-group CORP_IN in
 no shutdown
!
router ospf 1
 router-id 10.255.0.1
 network 10.0.1.0 0.0.0.3 area 0
 network 10.0.2.0 0.0.0.3 area 0
 network 10.10.1.0 0.0.0.255 area 0
 network 10.255.0.1 0.0.0.0 area 0
!
router bgp 65001
 bgp router-id 10.255.0.1
 neighbor 10.0.1.2 remote-as 65000
 neighbor 10.0.2.2 remote-as 65000
!
end
";

const SPINE_1_EOS: &str = "\
hostname spine-1
!
ntp server 192.0.2.123
logging host 192.0.2.51
!
interface Loopback0
   ip address 10.255.0.11/32
!
interface Ethernet1
   no switchport
   ip address 10.0.1.2/30
!
interface Ethernet2
   no switchport
   ip address 10.0.3.2/30
!
interface Ethernet3
   no switchport
   ip address 10.0.99.1/30
   isis enable CORE
   isis circuit-type level-2
!
interface Ethernet4
   no switchport
   ip address 10.0.50.1/30
!
router isis CORE
   net 49.0001.0102.5500.0011.00
   is-type level-2
!
router ospf 1
   router-id 10.255.0.11
   network 10.0.1.0/30 area 0.0.0.0
   network 10.0.3.0/30 area 0.0.0.0
   network 10.0.50.0/30 area 0.0.0.0
   network 10.255.0.11/32 area 0.0.0.0
!
router bgp 65000
   router-id 10.255.0.11
   neighbor 10.0.1.1 remote-as 65001
   neighbor 10.0.3.1 remote-as 65002
!
";

const SPINE_2_EOS: &str = "\
hostname spine-2
!
ntp server 192.0.2.123
logging host 192.0.2.51
!
interface Loopback0
   ip address 10.255.0.12/32
!
interface Ethernet1
   no switchport
   ip address 10.0.2.2/30
!
interface Ethernet2
   no switchport
   ip address 10.0.4.2/30
!
interface Ethernet3
   no switchport
   ip address 10.0.99.2/30
   isis enable CORE
   isis circuit-type level-2
!
router isis CORE
   net 49.0001.0102.5500.0012.00
   is-type level-2
!
router ospf 1
   router-id 10.255.0.12
   network 10.0.2.0/30 area 0.0.0.0
   network 10.0.4.0/30 area 0.0.0.0
   network 10.255.0.12/32 area 0.0.0.0
!
router bgp 65000
   router-id 10.255.0.12
   neighbor 10.0.2.1 remote-as 65001
   neighbor 10.0.4.1 remote-as 65002
!
";

const LEAF_B_JUNOS: &str = "\
set system host-name leaf-b
set interfaces lo0 unit 0 family inet address 10.255.0.2/32
set interfaces ge-0/0/0 unit 0 family inet address 10.0.3.1/30
set interfaces ge-0/0/1 unit 0 family inet address 10.0.4.1/30
set interfaces ge-0/0/2 unit 0 family inet address 10.20.1.1/24
set interfaces ge-0/0/3 unit 0 family inet address 10.30.1.1/24
set routing-options router-id 10.255.0.2
set routing-options autonomous-system 65002
set protocols ospf area 0.0.0.0 interface ge-0/0/0.0
set protocols ospf area 0.0.0.0 interface ge-0/0/1.0
set protocols ospf area 0.0.0.0 interface ge-0/0/2.0
set protocols ospf area 0.0.0.0 interface ge-0/0/3.0
set protocols ospf area 0.0.0.0 interface lo0.0
set protocols bgp group SPINES type external
set protocols bgp group SPINES peer-as 65000
set protocols bgp group SPINES neighbor 10.0.3.2
set protocols bgp group SPINES neighbor 10.0.4.2
";

const WAN_GW_EOS: &str = "\
hostname wan-gw
!
interface Loopback0
   ip address 10.255.0.50/32
!
interface Ethernet1
   no switchport
   ip address 10.0.50.2/30
!
interface Ethernet2
   no switchport
   ip address 10.0.60.1/30
!
router ospf 1
   router-id 10.255.0.50
   network 10.0.50.0/30 area 0.0.0.0
   network 10.0.60.0/30 area 0.0.0.0
   network 10.255.0.50/32 area 0.0.0.0
!
";

const DMZ_EDGE_IOS: &str = "\
hostname dmz-edge
!
ip ssh version 2
ntp server 192.0.2.123
logging host 192.0.2.51
!
ip access-list extended DMZ_IN
 10 deny ip any 10.30.1.0 0.0.0.255
 20 deny tcp any 10.10.1.0 0.0.0.255 eq 22
 30 permit tcp any 10.20.1.0 0.0.0.255 eq 443
 40 permit ip any any
!
interface Loopback0
 ip address 10.255.0.60 255.255.255.255
!
interface GigabitEthernet0/0
 ip address 10.0.60.2 255.255.255.252
 no shutdown
!
interface GigabitEthernet0/1
 ip address 172.16.10.1 255.255.255.0
 ip access-group DMZ_IN in
 no shutdown
!
router ospf 1
 router-id 10.255.0.60
 network 10.0.60.0 0.0.0.3 area 0
 network 172.16.10.0 0.0.0.255 area 0
 network 10.255.0.60 0.0.0.0 area 0
!
end
";

#[derive(Debug, Deserialize)]
struct ManagementPosturePolicy {
    nodes: Vec<String>,
    required_checks: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct FleetPolicyDocument {
    policy_id: String,
    description: String,
    baseline_suite: NetworkAuditSuite,
    management_posture: ManagementPosturePolicy,
    differential_suite: NetworkAuditSuite,
}

#[derive(Debug, Serialize)]
struct PostureSummary {
    checked_nodes: usize,
    failures: usize,
    passed: bool,
}

#[derive(Debug, Serialize)]
struct CombinedAuditOutput {
    policy_id: String,
    total_rules: usize,
    all_passed: bool,
    baseline_report: AuditReport,
    management_posture: PostureSummary,
    differential_report: AuditReport,
}

fn build_snapshot(leaf_a_cfg: &str) -> Result<NetworkSnapshot, Box<dyn std::error::Error>> {
    let opts = LoweringOptions::default();
    let snap = NetworkSnapshot::new()
        .with_device("leaf-a", device_from_text("cisco_ios", leaf_a_cfg, opts)?)
        .with_device(
            "spine-1",
            device_from_text("arista_eos", SPINE_1_EOS, opts)?,
        )
        .with_device(
            "spine-2",
            device_from_text("arista_eos", SPINE_2_EOS, opts)?,
        )
        .with_device(
            "leaf-b",
            device_from_text("juniper_junos", LEAF_B_JUNOS, opts)?,
        )
        .with_device("wan-gw", device_from_text("arista_eos", WAN_GW_EOS, opts)?)
        .with_device(
            "dmz-edge",
            device_from_text("cisco_ios", DMZ_EDGE_IOS, opts)?,
        );
    Ok(snap)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let started = Instant::now();
    let policy: FleetPolicyDocument = serde_json::from_str(POLICY_JSON)?;
    let total_rules = policy.baseline_suite.len() + policy.differential_suite.len() + 1; // +1 for fleet management_posture gate

    println!("=== Policy-as-JSON Fleet Audit: {} ===", policy.policy_id);
    println!("{}\n", policy.description);

    // 1. Build baseline & candidate snapshots + converged dataplanes
    let baseline_snap = build_snapshot(LEAF_A_IOS)?;
    let baseline_dp = Dataplane::from_snapshot(&baseline_snap);
    let candidate_snap = build_snapshot(LEAF_A_IOS_CANDIDATE)?;
    let candidate_dp = Dataplane::from_snapshot(&candidate_snap);

    // 2. Evaluate baseline NetworkAuditSuite (23 rules)
    let baseline_report = policy.baseline_suite.evaluate(&baseline_snap, &baseline_dp);

    // 3. Evaluate ManagementPostureQuestion (rule 24)
    let posture_q = ManagementPostureQuestion {
        nodes: policy.management_posture.nodes.clone(),
        failures_only: true,
    };
    let posture_table = posture_q.evaluate(&baseline_snap);
    let posture_failures = posture_table
        .rows()
        .iter()
        .filter(|row| {
            row.get("check").and_then(|v| v.as_str()).is_some_and(|c| {
                policy
                    .management_posture
                    .required_checks
                    .iter()
                    .any(|req| req == c)
            })
        })
        .count();
    let posture_summary = PostureSummary {
        checked_nodes: policy.management_posture.nodes.len(),
        failures: posture_failures,
        passed: posture_failures == 0,
    };

    // 4. Evaluate differential suite (rules 25-26)
    let differential_report = policy
        .differential_suite
        .evaluate_differential(&baseline_dp, &candidate_dp);

    // 5. Print structured terminal summary
    println!("{:<38} {:<8} Summary", "Rule Name", "Status");
    println!("{}", "-".repeat(92));
    for f in &baseline_report.findings {
        let status = if f.passed { "PASS" } else { "FAIL" };
        println!("{:<38} [{:<4}]   {}", f.name, status, f.summary);
    }
    println!(
        "{:<38} [{:<4}]   checked {} nodes ({} posture failures)",
        "24_management_posture_hardening",
        if posture_summary.passed {
            "PASS"
        } else {
            "FAIL"
        },
        posture_summary.checked_nodes,
        posture_summary.failures,
    );
    for f in &differential_report.findings {
        let status = if f.passed { "PASS" } else { "FAIL" };
        println!("{:<38} [{:<4}]   {}", f.name, status, f.summary);
    }

    let all_passed =
        baseline_report.all_passed() && posture_summary.passed && differential_report.all_passed();
    if !all_passed {
        return Err(format!("expected all {total_rules} policy rules to pass").into());
    }

    let output = CombinedAuditOutput {
        policy_id: policy.policy_id,
        total_rules,
        all_passed,
        baseline_report,
        management_posture: posture_summary,
        differential_report,
    };
    let json_report = serde_json::to_string_pretty(&output)?;
    println!(
        "\n[PASS] All {total_rules}/{total_rules} policy rules passed in {:.2} ms (JSON report: {} bytes)",
        started.elapsed().as_secs_f64() * 1000.0,
        json_report.len(),
    );
    println!("\n--- JSON Report Excerpt ---");
    for line in json_report.lines().take(24) {
        println!("{line}");
    }
    println!("  ... ({} total JSON lines)", json_report.lines().count());
    Ok(())
}
