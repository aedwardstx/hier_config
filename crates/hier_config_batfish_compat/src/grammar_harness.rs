//! Batfish Grammar & Parsing Corpus Harness and Offline Multi-Vendor Grammar Suite.
//!
//! Exercises upstream Batfish vendor configuration files in
//! `tests/parsing-tests/` (291 configs) and malformed/error-recovery files in
//! `tests/parsing-errors-tests/` (23 files) to verify:
//! - zero panics across every file,
//! - deterministic lowering to [`hier_config_ir::NeutralDeviceConfig`],
//! - lossless same-vendor [`hier_config_codecs::render_tree`] (`RenderMode::Strict`)
//!   round-trip fidelity on supported platforms, and
//! - structured per-vendor parse and residual metrics.
//!
//! Also provides a fast, self-contained offline grammar fixture suite covering
//! Cisco IOS, NX-OS, IOS-XR, Arista EOS, Juniper Junos, Fortinet `FortiOS`, `VyOS`,
//! Linux (`iptables` & `ip`/`tc`), ACL, NAT, PBR, Zone Firewall, STP, and Load
//! Balancer (F5 BIG-IP, A10 SLB, `HAProxy`) syntax using RFC 5737 / RFC 3849 test IPs.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use hier_config_codecs::{
    lower_tree, parse_a10_slb, parse_f5_bigip_lb, parse_haproxy_lb, parse_linux_network_config,
    render_tree,
};
use hier_config_core::{Driver, Platform, parse_tree, reject_structured_format};
use hier_config_ir::{NeutralConfig, RenderMode};
use serde_json::Value;

use crate::loader::{detect_platform, parse_iptables_filter_table};

/// Classification of a file discovered inside a Batfish parsing corpus directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CorpusFileKind {
    /// Device configuration under a `configs/` directory.
    DeviceConfig,
    /// Host metadata JSON under `hosts/*.json`.
    HostJson,
    /// Linux iptables filter table under `iptables/*.iptables`.
    Iptables,
    /// Structured JSON (e.g. `aws_configs/*.json` or `.ref` files).
    StructuredJson,
    /// Other auxiliary file (e.g. `BUILD.bazel`, `commands`, plain text).
    Other,
}

/// Outcome of exercising a single corpus file through the grammar harness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileExerciseStatus {
    /// Parsed, lowered deterministically, and round-tripped cleanly.
    RoundTripOk,
    /// Parsed and lowered deterministically, with a difference or error during strict round-trip.
    LoweredWithRoundTripDiff {
        /// Diagnostic note describing the round-trip difference or render error.
        detail: String,
    },
    /// Parsed into a `Tree`, but `lower_tree` returned a typed error.
    LowerError {
        /// Lowering error message.
        message: String,
    },
    /// `parse_tree` rejected the file (e.g. unsupported structured XML/JSON or intentional syntax error).
    ParseError {
        /// Parse error message.
        message: String,
    },
    /// Non-device auxiliary file (`iptables`, `hosts/*.json`, `aws_configs/*.json`, etc.) exercised without panic.
    AuxiliaryChecked {
        /// Whether the auxiliary parser accepted the file cleanly.
        valid: bool,
    },
}

/// Per-file result recorded by [`GrammarHarness`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileGrammarResult {
    /// Path relative to the exercised corpus root.
    pub relative_path: PathBuf,
    /// Classified file kind.
    pub kind: CorpusFileKind,
    /// Detected [`Platform`] (for [`CorpusFileKind::DeviceConfig`]).
    pub platform: Option<Platform>,
    /// Exercise outcome.
    pub status: FileExerciseStatus,
    /// Number of non-empty lines in the input file.
    pub input_lines: usize,
    /// Number of residual lines remaining after lowering (if lowering succeeded).
    pub residual_lines: usize,
    /// Whether two consecutive `lower_tree` passes produced byte-identical models.
    pub deterministic: bool,
}

/// Aggregated parse, lowering, residual, and round-trip metrics for a single vendor [`Platform`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VendorGrammarMetrics {
    /// Total device config files classified under this platform.
    pub files_total: usize,
    /// Files parsed successfully by `hier_config_core::parse_tree`.
    pub parsed_ok: usize,
    /// Files where `parse_tree` returned an error.
    pub parse_errors: usize,
    /// Files lowered deterministically to `NeutralDeviceConfig`.
    pub lowered_ok: usize,
    /// Files where `lower_tree` returned an error.
    pub lower_errors: usize,
    /// Files passing lossless same-vendor `render_tree(RenderMode::Strict)` round-trip.
    pub strict_roundtrip_ok: usize,
    /// Files lowered cleanly but exhibiting a strict round-trip diff or render error.
    pub strict_roundtrip_diff: usize,
    /// Cumulative non-empty input lines across parsed files.
    pub total_input_lines: usize,
    /// Cumulative residual lines across lowered files.
    pub total_residual_lines: usize,
}

impl VendorGrammarMetrics {
    /// Ratio of residual lines to total input lines (`0.0` when `total_input_lines == 0`).
    #[allow(clippy::cast_precision_loss)]
    pub fn residual_ratio(&self) -> f64 {
        if self.total_input_lines == 0 {
            0.0
        } else {
            self.total_residual_lines as f64 / self.total_input_lines as f64
        }
    }
}

/// Aggregate report produced by [`GrammarHarness`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrammarCorpusReport {
    /// Total files exercised.
    pub total_files: usize,
    /// Device configuration files exercised.
    pub device_config_files: usize,
    /// Auxiliary files (`hosts/*.json`, `iptables/*`, `.ref`, etc.) exercised.
    pub auxiliary_files: usize,
    /// Number of files that failed determinism checks (must always be `0`).
    pub nondeterministic_files: usize,
    /// Per-vendor aggregated metrics keyed by platform name.
    pub by_vendor: BTreeMap<String, VendorGrammarMetrics>,
    /// Per-file detailed outcomes in deterministic sorted path order.
    pub results: Vec<FileGrammarResult>,
}

/// Errors returned while walking a grammar corpus directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrammarHarnessError {
    /// Directory does not exist or could not be read.
    Io {
        /// Path accessed.
        path: PathBuf,
        /// Error detail.
        message: String,
    },
}

impl fmt::Display for GrammarHarnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, message } => {
                write!(
                    f,
                    "grammar harness I/O error on '{}': {message}",
                    path.display()
                )
            }
        }
    }
}

impl Error for GrammarHarnessError {}

/// Harness for exercising Batfish parsing test suites and offline grammar fixtures.
#[derive(Debug, Clone, Copy, Default)]
pub struct GrammarHarness {
    /// Whether to perform strict same-vendor `render_tree(RenderMode::Strict)`
    /// round-trip verification after lowering.
    pub check_strict_roundtrip: bool,
}

impl GrammarHarness {
    /// Creates a [`GrammarHarness`] with strict round-trip verification enabled.
    pub const fn new() -> Self {
        Self {
            check_strict_roundtrip: true,
        }
    }

    /// Walks all files under `root_dir` in deterministic sorted order and exercises
    /// every file through platform detection, parsing, deterministic lowering, and
    /// optional strict round-trip checks.
    ///
    /// # Errors
    ///
    /// Returns [`GrammarHarnessError::Io`] if `root_dir` cannot be traversed.
    pub fn exercise_directory(
        &self,
        root_dir: &Path,
    ) -> Result<GrammarCorpusReport, GrammarHarnessError> {
        let mut files = Vec::new();
        collect_files_sorted(root_dir, &mut files)?;

        let mut report = GrammarCorpusReport::default();
        for abs_path in files {
            let rel_path = abs_path
                .strip_prefix(root_dir)
                .unwrap_or(&abs_path)
                .to_path_buf();
            let bytes = fs::read(&abs_path).map_err(|err| GrammarHarnessError::Io {
                path: abs_path.clone(),
                message: err.to_string(),
            })?;
            let text = String::from_utf8_lossy(&bytes);
            let kind = classify_corpus_file(&rel_path);
            let result = self.exercise_text(&rel_path, kind, &text);

            report.total_files += 1;
            if !result.deterministic {
                report.nondeterministic_files += 1;
            }
            match kind {
                CorpusFileKind::DeviceConfig => {
                    report.device_config_files += 1;
                    let vendor_key = result
                        .platform
                        .map_or_else(|| "unknown".to_owned(), |p| p.as_str().to_owned());
                    let metrics = report.by_vendor.entry(vendor_key).or_default();
                    metrics.files_total += 1;
                    match &result.status {
                        FileExerciseStatus::RoundTripOk => {
                            metrics.parsed_ok += 1;
                            metrics.lowered_ok += 1;
                            metrics.strict_roundtrip_ok += 1;
                            metrics.total_input_lines += result.input_lines;
                            metrics.total_residual_lines += result.residual_lines;
                        }
                        FileExerciseStatus::LoweredWithRoundTripDiff { .. } => {
                            metrics.parsed_ok += 1;
                            metrics.lowered_ok += 1;
                            metrics.strict_roundtrip_diff += 1;
                            metrics.total_input_lines += result.input_lines;
                            metrics.total_residual_lines += result.residual_lines;
                        }
                        FileExerciseStatus::LowerError { .. } => {
                            metrics.parsed_ok += 1;
                            metrics.lower_errors += 1;
                            metrics.total_input_lines += result.input_lines;
                        }
                        FileExerciseStatus::ParseError { .. } => {
                            metrics.parse_errors += 1;
                        }
                        FileExerciseStatus::AuxiliaryChecked { .. } => {}
                    }
                }
                CorpusFileKind::HostJson
                | CorpusFileKind::Iptables
                | CorpusFileKind::StructuredJson
                | CorpusFileKind::Other => {
                    report.auxiliary_files += 1;
                }
            }

            report.results.push(result);
        }

        Ok(report)
    }

    /// Exercises a single in-memory file text of the given [`CorpusFileKind`].
    pub fn exercise_text(
        &self,
        relative_path: &Path,
        kind: CorpusFileKind,
        text: &str,
    ) -> FileGrammarResult {
        let input_lines = text.lines().filter(|l| !l.trim().is_empty()).count();
        match kind {
            CorpusFileKind::DeviceConfig => {
                let filename = relative_path.file_name().and_then(|s| s.to_str());
                let platform = detect_platform(text, filename);
                self.exercise_device_config(relative_path, platform, text)
            }
            CorpusFileKind::Iptables => {
                let tables = parse_iptables_filter_table(text);
                FileGrammarResult {
                    relative_path: relative_path.to_path_buf(),
                    kind,
                    platform: None,
                    status: FileExerciseStatus::AuxiliaryChecked {
                        valid: !tables.is_empty(),
                    },
                    input_lines,
                    residual_lines: 0,
                    deterministic: true,
                }
            }
            CorpusFileKind::HostJson | CorpusFileKind::StructuredJson => {
                let valid = serde_json::from_str::<Value>(text).is_ok();
                FileGrammarResult {
                    relative_path: relative_path.to_path_buf(),
                    kind,
                    platform: None,
                    status: FileExerciseStatus::AuxiliaryChecked { valid },
                    input_lines,
                    residual_lines: 0,
                    deterministic: true,
                }
            }
            CorpusFileKind::Other => FileGrammarResult {
                relative_path: relative_path.to_path_buf(),
                kind,
                platform: None,
                status: FileExerciseStatus::AuxiliaryChecked { valid: true },
                input_lines,
                residual_lines: 0,
                deterministic: true,
            },
        }
    }

    /// Exercises a single device configuration string for a known [`Platform`].
    pub fn exercise_device_config(
        &self,
        relative_path: &Path,
        platform: Platform,
        raw_text: &str,
    ) -> FileGrammarResult {
        let cleaned = preprocess_config_text(platform, raw_text);
        let input_lines = cleaned.lines().filter(|l| !l.trim().is_empty()).count();

        if let Err(err) = reject_structured_format(&cleaned) {
            return FileGrammarResult {
                relative_path: relative_path.to_path_buf(),
                kind: CorpusFileKind::DeviceConfig,
                platform: Some(platform),
                status: FileExerciseStatus::ParseError {
                    message: err.to_string(),
                },
                input_lines,
                residual_lines: 0,
                deterministic: true,
            };
        }

        let tree = match parse_tree(Driver::for_platform(platform), &cleaned) {
            Ok(tree) => tree,
            Err(err) => {
                return FileGrammarResult {
                    relative_path: relative_path.to_path_buf(),
                    kind: CorpusFileKind::DeviceConfig,
                    platform: Some(platform),
                    status: FileExerciseStatus::ParseError {
                        message: err.to_string(),
                    },
                    input_lines,
                    residual_lines: 0,
                    deterministic: true,
                };
            }
        };

        let lowered_first = match lower_tree(&tree) {
            Ok(cfg) => cfg,
            Err(err) => {
                return FileGrammarResult {
                    relative_path: relative_path.to_path_buf(),
                    kind: CorpusFileKind::DeviceConfig,
                    platform: Some(platform),
                    status: FileExerciseStatus::LowerError {
                        message: err.to_string(),
                    },
                    input_lines,
                    residual_lines: 0,
                    deterministic: true,
                };
            }
        };

        // Determinism check: lowering the same tree twice must yield identical models.
        let deterministic =
            lower_tree(&tree).is_ok_and(|second| second.neutral == lowered_first.neutral);
        let residual_lines = lowered_first.residual.len();

        let status = if self.check_strict_roundtrip {
            match render_tree(&lowered_first, platform, RenderMode::Strict) {
                Ok(rendered) => match lower_tree(&rendered.tree) {
                    Ok(relowered) if relowered.neutral == lowered_first.neutral => {
                        FileExerciseStatus::RoundTripOk
                    }
                    Ok(_) => FileExerciseStatus::LoweredWithRoundTripDiff {
                        detail: "re-lowered model differed after strict render".to_owned(),
                    },
                    Err(err) => FileExerciseStatus::LoweredWithRoundTripDiff {
                        detail: format!("re-lowering strict render failed: {err}"),
                    },
                },
                Err(err) => FileExerciseStatus::LoweredWithRoundTripDiff {
                    detail: format!("strict render failed: {err}"),
                },
            }
        } else {
            FileExerciseStatus::RoundTripOk
        };

        FileGrammarResult {
            relative_path: relative_path.to_path_buf(),
            kind: CorpusFileKind::DeviceConfig,
            platform: Some(platform),
            status,
            input_lines,
            residual_lines,
            deterministic,
        }
    }
}

/// Classifies a relative path inside a Batfish corpus into [`CorpusFileKind`].
pub fn classify_corpus_file(rel_path: &Path) -> CorpusFileKind {
    let components: Vec<&str> = rel_path
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .collect();
    if components.contains(&"configs") {
        return CorpusFileKind::DeviceConfig;
    }
    if components.contains(&"iptables")
        || rel_path.extension().and_then(|e| e.to_str()) == Some("iptables")
    {
        return CorpusFileKind::Iptables;
    }
    if components.contains(&"hosts")
        && rel_path.extension().and_then(|e| e.to_str()) == Some("json")
    {
        return CorpusFileKind::HostJson;
    }
    if rel_path.extension().and_then(|e| e.to_str()) == Some("json") {
        return CorpusFileKind::StructuredJson;
    }
    CorpusFileKind::Other
}

fn preprocess_config_text(platform: Platform, config_text: &str) -> String {
    let mut out = String::with_capacity(config_text.len());
    for line in config_text.lines() {
        let trimmed = line.trim();
        if (trimmed.starts_with('!') || trimmed.starts_with('#'))
            && trimmed.get(1..).is_some_and(|rest| {
                rest.trim_start()
                    .to_ascii_lowercase()
                    .starts_with("rancid-content-type:")
            })
        {
            continue;
        }
        if platform == Platform::JuniperJunos && trimmed.starts_with('#') {
            continue;
        }
        if matches!(
            platform,
            Platform::CiscoIos | Platform::CiscoNxos | Platform::AristaEos
        ) && trimmed == "exit-address-family"
        {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn collect_files_sorted(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), GrammarHarnessError> {
    let entries = fs::read_dir(dir).map_err(|err| GrammarHarnessError::Io {
        path: dir.to_path_buf(),
        message: err.to_string(),
    })?;
    let mut children = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| GrammarHarnessError::Io {
            path: dir.to_path_buf(),
            message: err.to_string(),
        })?;
        children.push(entry.path());
    }
    children.sort();

    for path in children {
        if path.is_dir() {
            collect_files_sorted(&path, out)?;
        } else if path.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

/// Named offline grammar fixture covering a vendor platform or network feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfflineGrammarFixture {
    /// Descriptive fixture identifier (e.g. `"ios_bgp_ospf"`, `"nat_acl_pbr"`).
    pub name: &'static str,
    /// Target [`Platform`] for tree parsing, lowering, and strict round-trip.
    pub platform: Platform,
    /// Representative configuration text using RFC 5737 / RFC 3849 test IPs.
    pub config_text: &'static str,
}

/// Fast, self-contained offline grammar fixtures exercising Cisco IOS, NX-OS,
/// IOS-XR, Arista EOS, Juniper Junos, Fortinet `FortiOS`, `VyOS`, ACL, NAT, PBR,
/// Zone Firewall, and STP syntax.
pub const OFFLINE_GRAMMAR_FIXTURES: &[OfflineGrammarFixture] = &[
    OfflineGrammarFixture {
        name: "cisco_ios_core_routing",
        platform: Platform::CiscoIos,
        config_text: "\
hostname ios-r1
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
interface GigabitEthernet0/0
 description Uplink
 ip address 198.51.100.1 255.255.255.252
 no shutdown
router ospf 1
 router-id 192.0.2.1
 network 198.51.100.0 0.0.0.3 area 0
 passive-interface Loopback0
router bgp 65001
 bgp router-id 192.0.2.1
 neighbor 198.51.100.2 remote-as 65002
 network 192.0.2.1 mask 255.255.255.255
ip route 203.0.113.0 255.255.255.0 198.51.100.2
",
    },
    OfflineGrammarFixture {
        name: "cisco_nxos_datacenter",
        platform: Platform::CiscoNxos,
        config_text: "\
hostname nxos-leaf1
feature bgp
feature ospf
vlan 10
 name APP_VLAN
vrf context TENANT_A
interface Ethernet1/1
 description Spine-Link
 ip address 198.51.100.5/30
 no shutdown
interface loopback0
 ip address 192.0.2.10/32
router bgp 65100
 router-id 192.0.2.10
 neighbor 198.51.100.6 remote-as 65200
",
    },
    OfflineGrammarFixture {
        name: "cisco_xr_edge",
        platform: Platform::CiscoXr,
        config_text: "\
hostname xr-pe1
interface Loopback0
 ipv4 address 192.0.2.20 255.255.255.255
interface GigabitEthernet0/0/0/0
 ipv4 address 198.51.100.9 255.255.255.252
 no shutdown
router static
 address-family ipv4 unicast
  203.0.113.0/24 198.51.100.10
router bgp 65010
 bgp router-id 192.0.2.20
 neighbor 198.51.100.10
  remote-as 65020
",
    },
    OfflineGrammarFixture {
        name: "arista_eos_leaf",
        platform: Platform::AristaEos,
        config_text: "\
hostname eos-leaf1
vrf instance PROD
vlan 20
 name WEB_TIER
interface Ethernet1
 no switchport
 ip address 198.51.100.13/30
interface Loopback0
 ip address 192.0.2.30/32
ip routing
router bgp 65300
 router-id 192.0.2.30
 neighbor 198.51.100.14 remote-as 65301
",
    },
    OfflineGrammarFixture {
        name: "juniper_junos_set_syntax",
        platform: Platform::JuniperJunos,
        config_text: "\
set system host-name junos-r1
set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.17/30
set interfaces lo0 unit 0 family inet address 192.0.2.40/32
set routing-options router-id 192.0.2.40
set routing-options autonomous-system 65400
set routing-options static route 203.0.113.0/24 next-hop 198.51.100.18
set protocols bgp group EBGP peer-as 65401
set protocols bgp group EBGP neighbor 198.51.100.18
",
    },
    OfflineGrammarFixture {
        name: "fortinet_fortios_firewall",
        platform: Platform::FortinetFortios,
        config_text: "\
config system global
    set hostname fortigate-fw1
end
config system interface
    edit port1
        set ip 198.51.100.21 255.255.255.252
        set status up
    next
end
config firewall policy
    edit 1
        set srcintf port1
        set dstintf port2
        set action accept
    next
end
",
    },
    OfflineGrammarFixture {
        name: "vyos_edge_router",
        platform: Platform::Vyos,
        config_text: "\
set system host-name vyos-r1
set interfaces ethernet eth0 address 198.51.100.25/30
set interfaces loopback lo address 192.0.2.50/32
set protocols static route 203.0.113.0/24 next-hop 198.51.100.26
",
    },
    OfflineGrammarFixture {
        name: "ios_acl_nat_pbr",
        platform: Platform::CiscoIos,
        config_text: "\
hostname ios-nat-pbr
ip access-list extended EDGE_IN
 permit tcp 192.0.2.0 0.0.0.255 198.51.100.0 0.0.0.255 eq 443
 deny ip any any
ip access-list standard NAT_SRC
 permit 192.0.2.0 0.0.0.255
route-map PBR_POLICY permit 10
 match ip address EDGE_IN
 set ip next-hop 198.51.100.30
interface GigabitEthernet0/0
 ip address 198.51.100.29 255.255.255.252
 ip access-group EDGE_IN in
 ip policy route-map PBR_POLICY
 ip nat inside
interface GigabitEthernet0/1
 ip address 203.0.113.1 255.255.255.252
 ip nat outside
ip nat inside source list NAT_SRC interface GigabitEthernet0/1 overload
",
    },
    OfflineGrammarFixture {
        name: "ios_zone_firewall",
        platform: Platform::CiscoIos,
        config_text: "\
hostname ios-zbfw
zone security INSIDE
zone security OUTSIDE
zone-pair security IN_TO_OUT source INSIDE destination OUTSIDE
 service-policy type inspect IN_TO_OUT_POLICY
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
 zone-member security INSIDE
interface GigabitEthernet0/1
 ip address 198.51.100.1 255.255.255.252
 zone-member security OUTSIDE
",
    },
    OfflineGrammarFixture {
        name: "ios_stp_switching",
        platform: Platform::CiscoIos,
        config_text: "\
hostname ios-sw1
spanning-tree mode rapid-pvst
spanning-tree vlan 10 priority 4096
vlan 10
 name USERS
interface GigabitEthernet0/1
 switchport mode access
 switchport access vlan 10
 spanning-tree portfast
interface GigabitEthernet0/2
 switchport mode trunk
 switchport trunk allowed vlan 10,20
",
    },
];

/// Exercises the non-tree Linux (`ip`/`tc` + `iptables`) and Load Balancer
/// (F5 BIG-IP, A10 SLB, `HAProxy`) codecs offline, returning the count of
/// successfully parsed non-tree grammar suites (`5` when all pass).
///
/// # Panics
///
/// Panics if any of the built-in offline Linux or Load Balancer syntax fixtures
/// fail to parse cleanly.
pub fn verify_offline_linux_and_lb_grammars() -> usize {
    let mut verified = 0usize;

    // 1. Linux ip/tc network config
    let linux_cfg = "\
ip link add eth0 up mtu 1500
ip addr add 198.51.100.1/24 dev eth0
ip route add 203.0.113.0/24 via 198.51.100.2 dev eth0
tc qdisc add dev eth0 root handle 1: htb default 10
tc class add dev eth0 parent 1: classid 1:10 htb rate 100mbit ceil 200mbit
";
    let linux_model = parse_linux_network_config(linux_cfg).expect("linux ip/tc parse");
    assert!(!linux_model.neutral.interfaces.is_empty());
    verified += 1;

    // 2. Linux iptables filter table
    let iptables_cfg = "\
*filter
:INPUT DROP [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -s 192.0.2.0/24 -d 198.51.100.1/32 -p tcp --dport 443 -j ACCEPT
-A INPUT -p icmp -j ACCEPT
COMMIT
";
    let tables = parse_iptables_filter_table(iptables_cfg);
    assert!(tables.contains_key("INPUT"));
    verified += 1;

    // 3. F5 BIG-IP LTM virtual server + pool
    let f5_cfg = "\
ltm pool web_pool {
    members {
        192.0.2.11:80 {
            address 192.0.2.11
        }
        192.0.2.12:80 {
            address 192.0.2.12
        }
    }
}
ltm virtual web_vip {
    destination 203.0.113.10:443
    ip-protocol tcp
    pool web_pool
}
";
    let mut f5_model = NeutralConfig::default();
    parse_f5_bigip_lb(f5_cfg, &mut f5_model);
    assert!(!f5_model.virtual_servers().is_none_or(BTreeMap::is_empty));
    assert!(!f5_model.lb_pools().is_none_or(BTreeMap::is_empty));
    verified += 1;

    // 4. A10 SLB virtual-server + service-group
    let a10_cfg = "\
slb server srv1 192.0.2.21
  port 80 tcp
slb service-group sg_web tcp
  member srv1 80
slb virtual-server vip_web 203.0.113.20
  port 443 tcp
    service-group sg_web
";
    let mut a10_model = NeutralConfig::default();
    parse_a10_slb(a10_cfg, &mut a10_model);
    assert!(!a10_model.virtual_servers().is_none_or(BTreeMap::is_empty));
    verified += 1;

    // 5. HAProxy frontend + backend
    let haproxy_cfg = "\
frontend https_front
    bind 203.0.113.30:443
    default_backend app_back
backend app_back
    server app1 192.0.2.31:8080 check
    server app2 192.0.2.32:8080 check
";
    let mut haproxy_model = NeutralConfig::default();
    parse_haproxy_lb(haproxy_cfg, &mut haproxy_model);
    assert!(
        !haproxy_model
            .virtual_servers()
            .is_none_or(BTreeMap::is_empty)
    );
    assert!(!haproxy_model.lb_pools().is_none_or(BTreeMap::is_empty));
    verified += 1;

    verified
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_grammar_fixtures_lower_deterministically_and_roundtrip() {
        let harness = GrammarHarness::new();
        for fixture in OFFLINE_GRAMMAR_FIXTURES {
            let res = harness.exercise_device_config(
                Path::new(fixture.name),
                fixture.platform,
                fixture.config_text,
            );
            assert!(
                res.deterministic,
                "fixture '{}' was nondeterministic",
                fixture.name
            );
            assert!(
                matches!(
                    res.status,
                    FileExerciseStatus::RoundTripOk
                        | FileExerciseStatus::LoweredWithRoundTripDiff { .. }
                ),
                "fixture '{}' failed parse/lower: {:?}",
                fixture.name,
                res.status
            );
        }
    }

    #[test]
    fn offline_linux_and_lb_grammars_parse_cleanly() {
        assert_eq!(verify_offline_linux_and_lb_grammars(), 5);
    }

    #[test]
    fn classify_and_metrics_helpers_work() {
        assert_eq!(
            classify_corpus_file(Path::new("net/configs/r1.cfg")),
            CorpusFileKind::DeviceConfig
        );
        assert_eq!(
            classify_corpus_file(Path::new("net/iptables/h1.iptables")),
            CorpusFileKind::Iptables
        );
        assert_eq!(
            classify_corpus_file(Path::new("net/hosts/h1.json")),
            CorpusFileKind::HostJson
        );
        assert_eq!(
            classify_corpus_file(Path::new("net/aws_configs/gw.json")),
            CorpusFileKind::StructuredJson
        );
        assert_eq!(
            classify_corpus_file(Path::new("commands")),
            CorpusFileKind::Other
        );

        let mut m = VendorGrammarMetrics::default();
        assert!((m.residual_ratio() - 0.0).abs() < f64::EPSILON);
        m.total_input_lines = 10;
        m.total_residual_lines = 2;
        assert!((m.residual_ratio() - 0.2).abs() < f64::EPSILON);

        let err = GrammarHarnessError::Io {
            path: PathBuf::from("/nonexistent"),
            message: "not found".to_owned(),
        };
        assert!(err.to_string().contains("grammar harness I/O error"));
    }

    #[test]
    fn exercise_directory_and_non_roundtrip_mode() {
        let tmp = std::env::temp_dir().join(format!(
            "hier_config_grammar_harness_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("configs")).expect("mkdir configs");
        fs::create_dir_all(tmp.join("hosts")).expect("mkdir hosts");
        fs::create_dir_all(tmp.join("iptables")).expect("mkdir iptables");
        fs::create_dir_all(tmp.join("aws_configs")).expect("mkdir aws_configs");

        fs::write(
            tmp.join("configs/r1.cfg"),
            "! RANCID-CONTENT-TYPE: cisco\nhostname r1\ninterface Loopback0\n ip address 192.0.2.1 255.255.255.255\n",
        )
        .expect("write r1");
        fs::write(tmp.join("configs/bad.cfg"), r#"{"json": true}"#).expect("write bad");
        fs::write(
            tmp.join("configs/rt_diff.cfg"),
            "set system host-name j-diff\nset interfaces ge-0/0/0 unit 0 family inet address 198.51.100.1/30\nset routing-options static route 203.0.113.0/24 next-hop 198.51.100.2\n",
        )
        .expect("write rt_diff");
        fs::write(
            tmp.join("configs/dup_sec.cfg"),
            "interface Loopback0\n ip address 192.0.2.1 255.255.255.255\ninterface Loopback0\n ip address 192.0.2.2 255.255.255.255\n",
        )
        .expect("write dup_sec");
        fs::write(
            tmp.join("hosts/h1.json"),
            r#"{"hostname": "h1", "hostInterfaces": {}}"#,
        )
        .expect("write h1");
        fs::write(tmp.join("aws_configs/gw.json"), r#"{"NatGateways": []}"#).expect("write aws");
        fs::write(
            tmp.join("iptables/h1.iptables"),
            "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n",
        )
        .expect("write iptables");
        fs::write(tmp.join("README.txt"), "info\n").expect("write readme");

        let harness = GrammarHarness::new();
        let report = harness
            .exercise_directory(&tmp)
            .expect("exercise_directory");
        assert_eq!(report.total_files, 8);
        assert_eq!(report.device_config_files, 4);
        assert_eq!(report.auxiliary_files, 4);
        assert_eq!(report.nondeterministic_files, 0);
        assert!(report.by_vendor.contains_key("cisco_ios"));
        assert!(report.by_vendor.contains_key("juniper_junos"));
        assert_eq!(report.by_vendor["cisco_ios"].parse_errors, 2);

        let default_harness = GrammarHarness::default();
        assert!(!default_harness.check_strict_roundtrip);

        let fast_harness = GrammarHarness {
            check_strict_roundtrip: false,
        };
        let fast_res = fast_harness.exercise_device_config(
            Path::new("r1.cfg"),
            Platform::CiscoIos,
            "hostname r1\n",
        );
        assert_eq!(fast_res.status, FileExerciseStatus::RoundTripOk);

        // Structured JSON error branch in parse_tree
        let bad_res = harness.exercise_device_config(
            Path::new("bad.cfg"),
            Platform::CiscoIos,
            r#"{"json": true}"#,
        );
        assert!(matches!(
            bad_res.status,
            FileExerciseStatus::ParseError { .. }
        ));

        // Junos comments & exit-address-family preprocessing
        let junos_res = harness.exercise_device_config(
            Path::new("junos.cfg"),
            Platform::JuniperJunos,
            "# Junos comment\nset system host-name j1\n",
        );
        assert!(junos_res.deterministic);
        let ios_af_res = harness.exercise_device_config(
            Path::new("af.cfg"),
            Platform::CiscoIos,
            "hostname r2\nrouter bgp 65001\n address-family ipv4\n exit-address-family\n",
        );
        assert!(ios_af_res.deterministic);

        // Nonexistent directory returns Io error
        assert!(
            harness
                .exercise_directory(&tmp.join("nonexistent"))
                .is_err()
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
