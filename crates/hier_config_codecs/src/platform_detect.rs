//! Unified platform detection combining fast signature scanning with
//! best-fit trial-load fallback.
//!
//! - [`detect_platform_with_confidence`] / [`detect_platform_from_text`] perform
//!   a zero-allocation-friendly fast signature pass over the leading lines of a
//!   configuration file (suitable for sub-second 4,600-device repo discovery).
//! - [`detect_platform_best_fit`] runs the fast pass and, whenever confidence
//!   is low or the initial candidate yields a high strict residual ratio
//!   (`> 25%`), trial-parses the configuration against a curated shortlist of
//!   confusable platforms and selects the candidate with the lowest residual
//!   ratio (breaking ties by fewest forwarding-affecting unknowns).

use hier_config_core::{Platform, Tree};
use hier_config_ir::LoweringOptions;

use crate::{lower_tree_with_opts, preprocess_config_text};

/// Default residual ratio threshold above which [`detect_platform_best_fit`]
/// triggers a trial-load comparison across candidate platforms.
pub const HIGH_RESIDUAL_RATIO_THRESHOLD: f64 = 0.25;

/// Candidate shortlist evaluated during best-fit trial-load fallback.
pub const BEST_FIT_SHORTLIST: &[Platform] = &[
    Platform::CiscoIos,
    Platform::AristaEos,
    Platform::CiscoNxos,
    Platform::HpProcurve,
    Platform::ArubaAoscx,
    Platform::CiscoXr,
    Platform::JuniperJunos,
    Platform::RuckusFastiron,
];

/// Confidence level of a fast signature platform detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectionConfidence {
    /// Matched an unambiguous vendor header or platform-exclusive syntax marker.
    High,
    /// Matched a secondary vendor idiom or heuristic marker.
    Medium,
    /// Default fallback (`Platform::CiscoIos`) with no specific vendor marker.
    Low,
}

impl DetectionConfidence {
    /// Lowercase string label for serialization/reporting.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// Result of fast signature-based platform detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformDetection {
    /// Detected [`Platform`].
    pub platform: Platform,
    /// Detection confidence.
    pub confidence: DetectionConfidence,
    /// Short machine-readable tag explaining which signature matched.
    pub reason: &'static str,
}

/// Result of best-fit platform detection (fast pass + optional trial-load).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BestFitDetection {
    /// Winning [`Platform`].
    pub platform: Platform,
    /// Effective confidence (`High` when trial-load found a clearly better fit).
    pub confidence: DetectionConfidence,
    /// Short machine-readable tag explaining the selection.
    pub reason: &'static str,
    /// Number of unmodeled residual leaf lines under the winning platform.
    pub residual_lines: usize,
    /// Number of non-comment configuration lines evaluated.
    pub total_lines: usize,
    /// `residual_lines / total_lines` in `[0.0, 1.0]` (or `1.0` on parse error).
    pub residual_ratio: f64,
    /// Number of residual leaves matching forwarding/routing/L2/security keywords.
    pub affecting_unknowns: usize,
    /// `true` if multi-platform trial-load comparison was executed.
    pub used_trial_load: bool,
}

/// Fast signature-based platform detection returning only the [`Platform`].
#[must_use]
pub fn detect_platform_from_text(text: &str) -> Platform {
    detect_platform_with_confidence(text).platform
}

/// Fast signature-based platform detection with confidence and match reason.
///
/// Inspects up to the first 120 lines of `text` so 4 KB sniff samples and
/// multi-thousand-device repositories stay sub-second.
#[must_use]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub fn detect_platform_with_confidence(text: &str) -> PlatformDetection {
    let mut in_procurve_vlan = false;
    let mut in_procurve_stacking = false;
    let mut seen_sysname = false;
    let mut seen_huawei_hint = false;
    let mut seen_comware_ver = false;
    let mut seen_aoscx_3tuple_intf = false;
    let mut seen_aoscx_vlan_hint = false;
    let mut seen_junos_system_brace = false;
    let mut seen_ios_marker = false;
    let mut seen_aruba_central = false;
    let mut seen_timesync = false;

    for line in text.lines().take(120) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let is_top_level = !line.starts_with(' ') && !line.starts_with('\t');

        // 1. Explicit RANCID headers.
        if let Some(det) = match_rancid_header(&lower) {
            return det;
        }

        // 2. Unambiguous Arista EOS headers & exclusive top-level stanzas.
        if let Some(det) = match_arista_eos(&lower, is_top_level) {
            return det;
        }

        // 3. Unambiguous HP ProCurve / ArubaOS-Switch markers.
        if let Some(det) = match_hp_procurve(
            &lower,
            is_top_level,
            &mut in_procurve_vlan,
            &mut in_procurve_stacking,
            &mut seen_aruba_central,
            &mut seen_timesync,
        ) {
            return det;
        }

        // 4. Unambiguous Cisco IOS-XR markers.
        if lower.starts_with("!! ios xr configuration")
            || lower.starts_with("!! building configuration...")
            || lower.starts_with("!! last configuration change at")
            || lower == "end-set"
            || lower == "end-policy"
            || (is_top_level
                && (lower.starts_with("route-policy ") || lower.starts_with("prefix-set ")))
        {
            return PlatformDetection {
                platform: Platform::CiscoXr,
                confidence: DetectionConfidence::High,
                reason: "cisco_xr_signature",
            };
        }

        // 5. Unambiguous Cisco NX-OS markers.
        if lower.starts_with("!command: show running-config")
            || lower.starts_with("!running configuration last done at:")
            || lower.contains("bios:version")
            || (is_top_level
                && (lower.starts_with("feature ")
                    || lower.starts_with("vpc domain ")
                    || lower.starts_with("vrf context ")))
        {
            return PlatformDetection {
                platform: Platform::CiscoNxos,
                confidence: DetectionConfidence::High,
                reason: "cisco_nxos_signature",
            };
        }

        // 6. Fortinet FortiOS markers.
        if lower == "config system global"
            || lower.starts_with("#config-version=")
            || lower == "config firewall policy"
            || lower == "config router static"
        {
            return PlatformDetection {
                platform: Platform::FortinetFortios,
                confidence: DetectionConfidence::High,
                reason: "fortios_signature",
            };
        }

        // 7. Nokia SR Linux markers.
        if lower.starts_with("set / system ")
            || lower.starts_with("set / interface ")
            || lower.starts_with("set / network-instance ")
            || lower == "enter candidate"
        {
            return PlatformDetection {
                platform: Platform::NokiaSrl,
                confidence: DetectionConfidence::High,
                reason: "nokia_srl_signature",
            };
        }

        // 8. VyOS vs Juniper Junos set-style markers.
        if lower.starts_with("set interfaces ethernet eth")
            || lower.starts_with("set system config-management ")
            || lower.starts_with("set firewall name ")
            || lower.starts_with("set nat source rule ")
            || lower.contains("vyatta-config-version")
        {
            return PlatformDetection {
                platform: Platform::Vyos,
                confidence: DetectionConfidence::High,
                reason: "vyos_signature",
            };
        }
        if lower.starts_with("set system ")
            || lower.starts_with("set interfaces ")
            || lower.starts_with("set routing-options ")
            || lower.starts_with("set protocols ")
            || lower.starts_with("set security ")
        {
            return PlatformDetection {
                platform: Platform::JuniperJunos,
                confidence: DetectionConfidence::High,
                reason: "junos_set_signature",
            };
        }
        if is_top_level && lower == "system {" {
            seen_junos_system_brace = true;
        } else if seen_junos_system_brace && is_top_level && lower == "interfaces {" {
            return PlatformDetection {
                platform: Platform::JuniperJunos,
                confidence: DetectionConfidence::High,
                reason: "junos_curly_signature",
            };
        }

        // 9. Aruba AOS-CX markers.
        if lower.contains("arubaos-cx")
            || (is_top_level
                && (lower.starts_with("ssh server vrf ")
                    || lower.starts_with("https-server vrf ")
                    || lower.starts_with("led locator ")
                    || lower == "vsx"
                    || lower.starts_with("system interface-group ")))
        {
            return PlatformDetection {
                platform: Platform::ArubaAoscx,
                confidence: DetectionConfidence::High,
                reason: "aruba_aoscx_signature",
            };
        }
        if is_top_level && is_aoscx_3tuple_interface(&lower) {
            seen_aoscx_3tuple_intf = true;
        }
        if !is_top_level && (lower.starts_with("vlan access ") || lower.starts_with("vlan trunk "))
        {
            seen_aoscx_vlan_hint = true;
        }
        if seen_aoscx_3tuple_intf && seen_aoscx_vlan_hint {
            return PlatformDetection {
                platform: Platform::ArubaAoscx,
                confidence: DetectionConfidence::High,
                reason: "aruba_aoscx_interface_vlan",
            };
        }

        // 10. Ruckus FastIron (Brocade / Foundry ICX).
        if is_top_level
            && (lower.starts_with("ver 08.")
                || lower.starts_with("ver 09.")
                || lower.starts_with("ver 10.")
                || lower.starts_with("stack unit ")
                || (lower.starts_with("module ") && lower.contains(" icx"))
                || lower.starts_with("lag \""))
        {
            return PlatformDetection {
                platform: Platform::RuckusFastiron,
                confidence: DetectionConfidence::High,
                reason: "ruckus_fastiron_signature",
            };
        }
        if !is_top_level
            && (lower.starts_with("tagged ethe ") || lower.starts_with("untagged ethe "))
        {
            return PlatformDetection {
                platform: Platform::RuckusFastiron,
                confidence: DetectionConfidence::High,
                reason: "ruckus_fastiron_vlan_ethe",
            };
        }

        // 11. Huawei VRP & HP Comware 5.
        if is_top_level && lower.starts_with("sysname ") {
            seen_sysname = true;
        }
        if lower.starts_with("!software version v") || lower == "display current-configuration" {
            return PlatformDetection {
                platform: Platform::HuaweiVrp,
                confidence: DetectionConfidence::High,
                reason: "huawei_vrp_header",
            };
        }
        if lower.starts_with("version 5.20") || lower.starts_with("interface bridge-aggregation") {
            seen_comware_ver = true;
        }
        if lower.starts_with("undo ")
            || lower.starts_with("interface gigabitethernet0/0/")
            || lower.starts_with("interface eth-trunk")
        {
            seen_huawei_hint = true;
        }

        // 12. Classic Cisco IOS / IOS-XE secondary markers.
        if is_top_level
            && (lower.starts_with("service timestamps debug datetime")
                || lower == "boot-start-marker"
                || lower.starts_with("version 12.")
                || lower.starts_with("version 15.")
                || lower.starts_with("version 16.")
                || lower.starts_with("version 17."))
        {
            seen_ios_marker = true;
        }
    }

    if seen_sysname && seen_comware_ver {
        return PlatformDetection {
            platform: Platform::HpComware5,
            confidence: DetectionConfidence::High,
            reason: "hp_comware5_signature",
        };
    }
    if seen_sysname && seen_huawei_hint {
        return PlatformDetection {
            platform: Platform::HuaweiVrp,
            confidence: DetectionConfidence::High,
            reason: "huawei_vrp_signature",
        };
    }
    if seen_aoscx_3tuple_intf {
        return PlatformDetection {
            platform: Platform::ArubaAoscx,
            confidence: DetectionConfidence::Medium,
            reason: "aruba_aoscx_3tuple_interface",
        };
    }
    if seen_ios_marker {
        return PlatformDetection {
            platform: Platform::CiscoIos,
            confidence: DetectionConfidence::Medium,
            reason: "cisco_ios_signature",
        };
    }

    PlatformDetection {
        platform: Platform::CiscoIos,
        confidence: DetectionConfidence::Low,
        reason: "default_fallback",
    }
}

fn match_rancid_header(lower: &str) -> Option<PlatformDetection> {
    const RANCID_MAP: &[(&str, Platform)] = &[
        ("rancid-content-type: arista", Platform::AristaEos),
        ("rancid-content-type: fortios", Platform::FortinetFortios),
        ("rancid-content-type: cisco-nx", Platform::CiscoNxos),
        ("rancid-content-type: cisco-xr", Platform::CiscoXr),
        ("rancid-content-type: juniper", Platform::JuniperJunos),
        ("rancid-content-type: hp", Platform::HpProcurve),
        ("rancid-content-type: procurve", Platform::HpProcurve),
        ("rancid-content-type: huawei", Platform::HuaweiVrp),
        ("rancid-content-type: foundry", Platform::RuckusFastiron),
        ("rancid-content-type: ruckus", Platform::RuckusFastiron),
        ("rancid-content-type: comware", Platform::HpComware5),
    ];
    if !lower.contains("rancid-content-type:") {
        return None;
    }
    for &(needle, platform) in RANCID_MAP {
        if lower.contains(needle) {
            return Some(PlatformDetection {
                platform,
                confidence: DetectionConfidence::High,
                reason: "rancid_header",
            });
        }
    }
    None
}

fn match_arista_eos(lower: &str, is_top_level: bool) -> Option<PlatformDetection> {
    if lower.starts_with("! command: show running-config") {
        return Some(PlatformDetection {
            platform: Platform::AristaEos,
            confidence: DetectionConfidence::High,
            reason: "arista_eos_command_header",
        });
    }
    if lower.starts_with("! device:")
        && (lower.contains("eos-")
            || lower.contains("dcs-")
            || lower.contains("ccs-")
            || lower.contains("veos"))
    {
        return Some(PlatformDetection {
            platform: Platform::AristaEos,
            confidence: DetectionConfidence::High,
            reason: "arista_eos_device_header",
        });
    }
    if lower.contains("boot system flash:/eos-") || lower.contains("boot system flash:eos-") {
        return Some(PlatformDetection {
            platform: Platform::AristaEos,
            confidence: DetectionConfidence::High,
            reason: "arista_eos_boot_image",
        });
    }
    if is_top_level
        && (lower.starts_with("transceiver qsfp")
            || lower.starts_with("daemon terminattr")
            || lower == "mlag configuration"
            || lower == "service routing protocols model multi-agent"
            || lower == "management api http-commands"
            || lower.starts_with("vlan internal order ascending range "))
    {
        return Some(PlatformDetection {
            platform: Platform::AristaEos,
            confidence: DetectionConfidence::High,
            reason: "arista_eos_stanza",
        });
    }
    None
}

fn match_hp_procurve(
    lower: &str,
    is_top_level: bool,
    in_procurve_vlan: &mut bool,
    in_procurve_stacking: &mut bool,
    seen_aruba_central: &mut bool,
    seen_timesync: &mut bool,
) -> Option<PlatformDetection> {
    if lower.starts_with(';')
        && (lower.contains("configuration editor")
            || lower.contains("created on release #")
            || lower.starts_with("; hpstack_"))
    {
        return Some(PlatformDetection {
            platform: Platform::HpProcurve,
            confidence: DetectionConfidence::High,
            reason: "hp_procurve_header",
        });
    }

    if is_top_level {
        if lower.starts_with("trunk ") && lower.contains(" trk") {
            return Some(PlatformDetection {
                platform: Platform::HpProcurve,
                confidence: DetectionConfidence::High,
                reason: "hp_procurve_trunk_trk",
            });
        }
        if lower.starts_with("module ") && lower.contains(" type j") {
            return Some(PlatformDetection {
                platform: Platform::HpProcurve,
                confidence: DetectionConfidence::High,
                reason: "hp_procurve_module_type",
            });
        }
        if lower == "aruba-central disable" || lower == "aruba-central enable" {
            *seen_aruba_central = true;
        }
        if lower == "timesync ntp" || lower == "timesync sntp" {
            *seen_timesync = true;
        }
        if *seen_aruba_central && *seen_timesync {
            return Some(PlatformDetection {
                platform: Platform::HpProcurve,
                confidence: DetectionConfidence::High,
                reason: "hp_procurve_aruba_central_timesync",
            });
        }
        *in_procurve_stacking = lower == "stacking";
        *in_procurve_vlan = lower
            .strip_prefix("vlan ")
            .and_then(|rest| rest.trim().parse::<u16>().ok())
            .is_some_and(|vid| (1..=4094).contains(&vid));
    } else {
        if *in_procurve_stacking && lower.starts_with("member ") && lower.contains(" type \"") {
            return Some(PlatformDetection {
                platform: Platform::HpProcurve,
                confidence: DetectionConfidence::High,
                reason: "hp_procurve_stacking_member",
            });
        }
        if *in_procurve_vlan
            && (lower.starts_with("untagged ")
                || lower.starts_with("no untagged ")
                || lower.starts_with("tagged "))
        {
            return Some(PlatformDetection {
                platform: Platform::HpProcurve,
                confidence: DetectionConfidence::High,
                reason: "hp_procurve_vlan_membership",
            });
        }
    }
    None
}

fn is_aoscx_3tuple_interface(lower: &str) -> bool {
    let Some(rest) = lower.strip_prefix("interface ") else {
        return false;
    };
    let mut parts = rest.trim().split('/');
    let (Some(a), Some(b), Some(c), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    !a.is_empty()
        && !b.is_empty()
        && !c.is_empty()
        && a.chars().all(|ch| ch.is_ascii_digit())
        && b.chars().all(|ch| ch.is_ascii_digit())
        && c.chars().all(|ch| ch.is_ascii_digit())
}

#[derive(Debug, Clone, Copy)]
struct TrialScore {
    platform: Platform,
    residual_lines: usize,
    total_lines: usize,
    residual_ratio: f64,
    affecting_unknowns: usize,
}

fn count_effective_lines(text: &str) -> usize {
    text.lines()
        .filter(|line| {
            let t = line.trim();
            !t.is_empty()
                && !t.starts_with('!')
                && !t.starts_with(';')
                && !t.starts_with('#')
                && !t.eq_ignore_ascii_case("exit")
                && !t.eq_ignore_ascii_case("end")
        })
        .count()
        .max(1)
}

fn is_affecting_keyword(lower: &str) -> bool {
    const KEYWORDS: &[&str] = &[
        "interface ",
        "vlan ",
        "router ",
        "ip route",
        "ipv6 route",
        "access-list",
        "ip access-list",
        "spanning-tree",
        "trunk ",
        "switchport",
        "untagged ",
        "tagged ",
        "vrf ",
        "neighbor ",
        "network ",
        "ip address",
        "policy ",
        "class ",
    ];
    KEYWORDS.iter().any(|kw| lower.starts_with(kw))
}

fn evaluate_candidate(platform: Platform, text: &str) -> Option<TrialScore> {
    let preprocessed = preprocess_config_text(platform, text);
    let tree = Tree::from_str(platform, &preprocessed).ok()?;
    let dev = lower_tree_with_opts(&tree, LoweringOptions::default()).ok()?;
    let total_lines = count_effective_lines(&preprocessed);
    let mut residual_lines = 0_usize;
    let mut affecting_unknowns = 0_usize;
    for (_, node) in dev.residual.tree.arena.iter() {
        if node.parent.is_some() && node.is_leaf() {
            residual_lines += 1;
            let lower = node.text.trim().to_ascii_lowercase();
            if is_affecting_keyword(&lower) {
                affecting_unknowns += 1;
            }
        }
    }
    #[allow(clippy::cast_precision_loss)]
    let residual_ratio = (residual_lines as f64 / total_lines as f64).min(1.0);
    Some(TrialScore {
        platform,
        residual_lines,
        total_lines,
        residual_ratio,
        affecting_unknowns,
    })
}

fn is_better_score(cand: TrialScore, best: TrialScore) -> bool {
    const EPS: f64 = 1e-6;
    if cand.residual_ratio + EPS < best.residual_ratio {
        return true;
    }
    if (cand.residual_ratio - best.residual_ratio).abs() <= EPS {
        if cand.affecting_unknowns != best.affecting_unknowns {
            return cand.affecting_unknowns < best.affecting_unknowns;
        }
        return cand.residual_lines < best.residual_lines;
    }
    false
}

/// Runs fast signature detection and, when confidence is not [`DetectionConfidence::High`]
/// or the initial candidate's strict residual ratio exceeds
/// [`HIGH_RESIDUAL_RATIO_THRESHOLD`] (`25%`), trial-parses the configuration
/// against [`BEST_FIT_SHORTLIST`] and returns the platform with the lowest
/// strict residual ratio (breaking ties by fewest forwarding-affecting unknowns).
#[must_use]
pub fn detect_platform_best_fit(text: &str, hint: Option<Platform>) -> BestFitDetection {
    let fast = detect_platform_with_confidence(text);
    let initial_platform = hint.unwrap_or(fast.platform);
    let initial_score = evaluate_candidate(initial_platform, text);

    let needs_trial = match initial_score {
        None => true,
        Some(score) => {
            (hint.is_none() && fast.confidence != DetectionConfidence::High)
                || score.residual_ratio > HIGH_RESIDUAL_RATIO_THRESHOLD
        }
    };

    if !needs_trial && let Some(score) = initial_score {
        return BestFitDetection {
            platform: score.platform,
            confidence: if hint.is_some() {
                DetectionConfidence::High
            } else {
                fast.confidence
            },
            reason: if hint.is_some() {
                "hint_verified"
            } else {
                fast.reason
            },
            residual_lines: score.residual_lines,
            total_lines: score.total_lines,
            residual_ratio: score.residual_ratio,
            affecting_unknowns: score.affecting_unknowns,
            used_trial_load: false,
        };
    }

    let mut best = initial_score;
    for &cand in BEST_FIT_SHORTLIST {
        if cand == initial_platform {
            continue;
        }
        if let Some(score) = evaluate_candidate(cand, text) {
            best = match best {
                None => Some(score),
                Some(prev) if is_better_score(score, prev) => Some(score),
                Some(prev) => Some(prev),
            };
        }
    }

    match best {
        Some(winner) => {
            let switched = winner.platform != initial_platform;
            let confidence = if switched || winner.residual_ratio <= HIGH_RESIDUAL_RATIO_THRESHOLD {
                DetectionConfidence::High
            } else {
                fast.confidence
            };
            let reason = if switched {
                "best_fit_trial_load"
            } else if hint.is_some() {
                "hint_verified"
            } else {
                fast.reason
            };
            BestFitDetection {
                platform: winner.platform,
                confidence,
                reason,
                residual_lines: winner.residual_lines,
                total_lines: winner.total_lines,
                residual_ratio: winner.residual_ratio,
                affecting_unknowns: winner.affecting_unknowns,
                used_trial_load: true,
            }
        }
        None => BestFitDetection {
            platform: initial_platform,
            confidence: DetectionConfidence::Low,
            reason: "trial_load_parse_failed",
            residual_lines: count_effective_lines(text),
            total_lines: count_effective_lines(text),
            residual_ratio: 1.0,
            affecting_unknowns: 0,
            used_trial_load: true,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_detects_arista_eos_command_and_device_headers() {
        let cfg = "! Command: show running-config\n\
                   ! device: leaf-01 (DCS-7280SR3-48YC8, EOS-4.34.9M)\n\
                   !\n\
                   hostname leaf-01\n";
        let det = detect_platform_with_confidence(cfg);
        assert_eq!(det.platform, Platform::AristaEos);
        assert_eq!(det.confidence, DetectionConfidence::High);
    }

    #[test]
    fn fast_detects_arista_eos_without_header_via_stanzas() {
        let cfg = "transceiver qsfp default-mode 4x10G\n\
                   service routing protocols model multi-agent\n\
                   hostname leaf-02\n";
        let det = detect_platform_with_confidence(cfg);
        assert_eq!(det.platform, Platform::AristaEos);
        assert_eq!(det.confidence, DetectionConfidence::High);
    }

    #[test]
    fn fast_detects_hp_procurve_header_and_syntax() {
        let cfg = "Running configuration:\n\
                   ; hpStack_WC Configuration Editor; Created on release #WC.16.11.0013\n\
                   hostname \"sw-edge-01\"\n";
        let det = detect_platform_with_confidence(cfg);
        assert_eq!(det.platform, Platform::HpProcurve);
        assert_eq!(det.confidence, DetectionConfidence::High);

        let no_hdr = "hostname \"sw-edge-02\"\n\
                      trunk 1/45,2/45 trk1 trunk\n\
                      vlan 10\n\
                         untagged 1/1-1/4\n\
                         exit\n";
        let det2 = detect_platform_with_confidence(no_hdr);
        assert_eq!(det2.platform, Platform::HpProcurve);
        assert_eq!(det2.confidence, DetectionConfidence::High);
    }

    #[test]
    fn fast_detects_nxos_aoscx_xr_junos_fortios_ruckus() {
        assert_eq!(
            detect_platform_from_text("!Command: show running-config\nfeature bgp\n"),
            Platform::CiscoNxos
        );
        assert_eq!(
            detect_platform_from_text("ssh server vrf mgmt\ninterface 1/1/1\n    vlan access 10\n"),
            Platform::ArubaAoscx
        );
        assert_eq!(
            detect_platform_from_text("!! IOS XR Configuration 7.5.2\nhostname xr-pe1\n"),
            Platform::CiscoXr
        );
        assert_eq!(
            detect_platform_from_text(
                "!! Building configuration...\n!! Last configuration change at Tue Jul 14 11:09:57 2026\nhostname xr-wan-1\n"
            ),
            Platform::CiscoXr
        );
        assert_eq!(
            detect_platform_from_text("set system host-name mx-core-1\n"),
            Platform::JuniperJunos
        );
        assert_eq!(
            detect_platform_from_text("#config-version=FG200F-7.2\nconfig system global\n"),
            Platform::FortinetFortios
        );
        assert_eq!(
            detect_platform_from_text("ver 09.0.10\nstack unit 1\n"),
            Platform::RuckusFastiron
        );
    }

    #[test]
    fn best_fit_recovers_procurve_even_when_headers_stripped() {
        // Stripped of `; Configuration Editor` and `trunk ... trk` lines:
        // uses ProCurve `interface 1/1` with `disable`/`name "..."` and `vlan` SVI.
        let stripped = r#"hostname "sw-access-01"
interface 1/1
   disable
   name "UPLINK"
   exit
interface 1/2
   name "SERVER_A"
   exit
vlan 10
   name "DATA"
   untagged 1/1-1/2
   ip address 10.10.10.1 255.255.255.0
   exit
spanning-tree
spanning-tree mode rapid-pvst
"#;
        let bf = detect_platform_best_fit(stripped, Some(Platform::CiscoIos));
        assert_eq!(bf.platform, Platform::HpProcurve);
        assert!(bf.used_trial_load);
        assert!(bf.residual_ratio < 0.10);
    }

    #[test]
    fn best_fit_recovers_arista_eos_when_headers_stripped_and_hint_is_ios() {
        let stripped = r#"hostname leaf-stripped
vrf instance PROD
ip routing vrf PROD
interface Vlan100
   vrf PROD
   ip address virtual 10.100.0.1/24
interface Vxlan1
   vxlan source-interface Loopback1
   vxlan udp-port 4789
   vxlan vlan 100 vni 10100
   vxlan vrf PROD vni 50001
"#;
        let bf = detect_platform_best_fit(stripped, Some(Platform::CiscoIos));
        assert_eq!(bf.platform, Platform::AristaEos);
        assert!(bf.used_trial_load);
        assert!(bf.residual_ratio < 0.20);
    }
}
