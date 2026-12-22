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
use hier_config_ir::{
    DeviceConfig, LoweringMode, LoweringOptions, lower_tree_model_only_with_codec_opts,
    lower_tree_with_codec_opts,
};

use crate::{codec_for_platform, lower_tree_with_opts, preprocess_config_text};

/// Default residual ratio threshold above which [`detect_platform_best_fit`]
/// triggers a trial-load comparison across candidate platforms.
pub const HIGH_RESIDUAL_RATIO_THRESHOLD: f64 = 0.25;

/// Maximum number of lines sampled per candidate during best-fit
/// `ForwardingOnly` trial ranking in [`detect_platform_best_fit_with_device`].
pub const BEST_FIT_SAMPLE_LINES: usize = 400;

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

const fn high(platform: Platform, reason: &'static str) -> PlatformDetection {
    PlatformDetection {
        platform,
        confidence: DetectionConfidence::High,
        reason,
    }
}

fn any_prefix(s: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|p| s.starts_with(p))
}

fn any_contains(s: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| s.contains(n))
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

impl BestFitDetection {
    const fn from_score(
        score: TrialScore,
        confidence: DetectionConfidence,
        reason: &'static str,
        used_trial_load: bool,
    ) -> Self {
        Self {
            platform: score.platform,
            confidence,
            reason,
            residual_lines: score.residual_lines,
            total_lines: score.total_lines,
            residual_ratio: score.residual_ratio,
            affecting_unknowns: score.affecting_unknowns,
            used_trial_load,
        }
    }
}

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)]
struct DetectState {
    in_procurve_vlan: bool,
    in_procurve_stacking: bool,
    seen_sysname: bool,
    seen_huawei_hint: bool,
    seen_comware_ver: bool,
    seen_aoscx_3tuple_intf: bool,
    seen_aoscx_vlan_hint: bool,
    seen_junos_system_brace: bool,
    seen_ios_marker: bool,
    seen_aruba_central: bool,
    seen_timesync: bool,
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
pub fn detect_platform_with_confidence(text: &str) -> PlatformDetection {
    let mut st = DetectState::default();

    for line in text.lines().take(120) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let is_top_level = !line.starts_with(' ') && !line.starts_with('\t');

        if let Some(det) = match_rancid_header(&lower)
            .or_else(|| match_arista_eos(&lower, is_top_level))
            .or_else(|| match_hp_procurve(&lower, is_top_level, &mut st))
            .or_else(|| match_other_platforms(&lower, is_top_level, &mut st))
        {
            return det;
        }
    }

    if st.seen_sysname && st.seen_comware_ver {
        return high(Platform::HpComware5, "hp_comware5_signature");
    }
    if st.seen_sysname && st.seen_huawei_hint {
        return high(Platform::HuaweiVrp, "huawei_vrp_signature");
    }
    let (platform, confidence, reason) = if st.seen_aoscx_3tuple_intf {
        (
            Platform::ArubaAoscx,
            DetectionConfidence::Medium,
            "aruba_aoscx_3tuple_interface",
        )
    } else if st.seen_ios_marker {
        (
            Platform::CiscoIos,
            DetectionConfidence::Medium,
            "cisco_ios_signature",
        )
    } else {
        (
            Platform::CiscoIos,
            DetectionConfidence::Low,
            "default_fallback",
        )
    };
    PlatformDetection {
        platform,
        confidence,
        reason,
    }
}

#[allow(clippy::too_many_lines)]
fn match_other_platforms(
    lower: &str,
    is_top_level: bool,
    st: &mut DetectState,
) -> Option<PlatformDetection> {
    // 4-8a: Stateless immediate-return signatures in strict priority order.
    let stateless: &[(Platform, &'static str, bool)] = &[
        (
            Platform::CiscoXr,
            "cisco_xr_signature",
            any_prefix(
                lower,
                &[
                    "!! ios xr configuration",
                    "!! building configuration...",
                    "!! last configuration change at",
                ],
            ) || matches!(lower, "end-set" | "end-policy")
                || (is_top_level && any_prefix(lower, &["route-policy ", "prefix-set "])),
        ),
        (
            Platform::CiscoNxos,
            "cisco_nxos_signature",
            any_prefix(
                lower,
                &[
                    "!command: show running-config",
                    "!running configuration last done at:",
                ],
            ) || lower.contains("bios:version")
                || (is_top_level
                    && any_prefix(lower, &["feature ", "vpc domain ", "vrf context "])),
        ),
        (
            Platform::FortinetFortios,
            "fortios_signature",
            lower.starts_with("#config-version=")
                || matches!(
                    lower,
                    "config system global" | "config firewall policy" | "config router static"
                ),
        ),
        (
            Platform::NokiaSrl,
            "nokia_srl_signature",
            any_prefix(
                lower,
                &[
                    "set / system ",
                    "set / interface ",
                    "set / network-instance ",
                ],
            ) || lower == "enter candidate",
        ),
        (
            Platform::Vyos,
            "vyos_signature",
            any_prefix(
                lower,
                &[
                    "set interfaces ethernet eth",
                    "set system config-management ",
                    "set firewall name ",
                    "set nat source rule ",
                ],
            ) || lower.contains("vyatta-config-version"),
        ),
        (
            Platform::JuniperJunos,
            "junos_set_signature",
            any_prefix(
                lower,
                &[
                    "set system ",
                    "set interfaces ",
                    "set routing-options ",
                    "set protocols ",
                    "set security ",
                ],
            ),
        ),
    ];
    if let Some(&(platform, reason, _)) = stateless.iter().find(|&&(_, _, matched)| matched) {
        return Some(high(platform, reason));
    }

    if is_top_level && lower == "system {" {
        st.seen_junos_system_brace = true;
    } else if st.seen_junos_system_brace && is_top_level && lower == "interfaces {" {
        return Some(high(Platform::JuniperJunos, "junos_curly_signature"));
    }

    // 9. Aruba AOS-CX.
    if lower.contains("arubaos-cx")
        || (is_top_level
            && (lower == "vsx"
                || any_prefix(
                    lower,
                    &[
                        "ssh server vrf ",
                        "https-server vrf ",
                        "led locator ",
                        "system interface-group ",
                    ],
                )))
    {
        return Some(high(Platform::ArubaAoscx, "aruba_aoscx_signature"));
    }
    st.seen_aoscx_3tuple_intf |= is_top_level && is_aoscx_3tuple_interface(lower);
    st.seen_aoscx_vlan_hint |= !is_top_level && any_prefix(lower, &["vlan access ", "vlan trunk "]);
    if st.seen_aoscx_3tuple_intf && st.seen_aoscx_vlan_hint {
        return Some(high(Platform::ArubaAoscx, "aruba_aoscx_interface_vlan"));
    }

    // 10. Ruckus FastIron (Brocade / Foundry ICX).
    if is_top_level
        && (any_prefix(
            lower,
            &["ver 08.", "ver 09.", "ver 10.", "stack unit ", "lag \""],
        ) || (lower.starts_with("module ") && lower.contains(" icx")))
    {
        return Some(high(Platform::RuckusFastiron, "ruckus_fastiron_signature"));
    }
    if !is_top_level && any_prefix(lower, &["tagged ethe ", "untagged ethe "]) {
        return Some(high(Platform::RuckusFastiron, "ruckus_fastiron_vlan_ethe"));
    }

    // 11. Huawei VRP & HP Comware 5.
    st.seen_sysname |= is_top_level && lower.starts_with("sysname ");
    if lower.starts_with("!software version v") || lower == "display current-configuration" {
        return Some(high(Platform::HuaweiVrp, "huawei_vrp_header"));
    }
    st.seen_comware_ver |= any_prefix(lower, &["version 5.20", "interface bridge-aggregation"]);
    st.seen_huawei_hint |= any_prefix(
        lower,
        &[
            "undo ",
            "interface gigabitethernet0/0/",
            "interface eth-trunk",
        ],
    );

    // 12. Classic Cisco IOS / IOS-XE secondary markers.
    st.seen_ios_marker |= is_top_level
        && (lower == "boot-start-marker"
            || any_prefix(
                lower,
                &[
                    "service timestamps debug datetime",
                    "version 12.",
                    "version 15.",
                    "version 16.",
                    "version 17.",
                ],
            ));
    None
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
    RANCID_MAP
        .iter()
        .find(|&&(needle, _)| lower.contains(needle))
        .map(|&(_, platform)| high(platform, "rancid_header"))
}

fn match_arista_eos(lower: &str, is_top_level: bool) -> Option<PlatformDetection> {
    let reason = if lower.starts_with("! command: show running-config") {
        "arista_eos_command_header"
    } else if lower.starts_with("! device:")
        && any_contains(lower, &["eos-", "dcs-", "ccs-", "veos"])
    {
        "arista_eos_device_header"
    } else if any_contains(
        lower,
        &["boot system flash:/eos-", "boot system flash:eos-"],
    ) {
        "arista_eos_boot_image"
    } else if is_top_level
        && (any_prefix(
            lower,
            &[
                "transceiver qsfp",
                "daemon terminattr",
                "vlan internal order ascending range ",
            ],
        ) || matches!(
            lower,
            "mlag configuration"
                | "service routing protocols model multi-agent"
                | "management api http-commands"
        ))
    {
        "arista_eos_stanza"
    } else {
        return None;
    };
    Some(high(Platform::AristaEos, reason))
}

fn match_hp_procurve(
    lower: &str,
    is_top_level: bool,
    st: &mut DetectState,
) -> Option<PlatformDetection> {
    if lower.starts_with(';')
        && (any_contains(lower, &["configuration editor", "created on release #"])
            || lower.starts_with("; hpstack_"))
    {
        return Some(high(Platform::HpProcurve, "hp_procurve_header"));
    }

    if is_top_level {
        if lower.starts_with("trunk ") && lower.contains(" trk") {
            return Some(high(Platform::HpProcurve, "hp_procurve_trunk_trk"));
        }
        if lower.starts_with("module ") && lower.contains(" type j") {
            return Some(high(Platform::HpProcurve, "hp_procurve_module_type"));
        }
        st.seen_aruba_central |= matches!(lower, "aruba-central disable" | "aruba-central enable");
        st.seen_timesync |= matches!(lower, "timesync ntp" | "timesync sntp");
        if st.seen_aruba_central && st.seen_timesync {
            return Some(high(
                Platform::HpProcurve,
                "hp_procurve_aruba_central_timesync",
            ));
        }
        st.in_procurve_stacking = lower == "stacking";
        st.in_procurve_vlan = lower
            .strip_prefix("vlan ")
            .and_then(|rest| rest.trim().parse::<u16>().ok())
            .is_some_and(|vid| (1..=4094).contains(&vid));
    } else {
        if st.in_procurve_stacking && lower.starts_with("member ") && lower.contains(" type \"") {
            return Some(high(Platform::HpProcurve, "hp_procurve_stacking_member"));
        }
        if st.in_procurve_vlan && any_prefix(lower, &["untagged ", "no untagged ", "tagged "]) {
            return Some(high(Platform::HpProcurve, "hp_procurve_vlan_membership"));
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
    [a, b, c]
        .into_iter()
        .all(|p| !p.is_empty() && p.bytes().all(|ch| ch.is_ascii_digit()))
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
    Some(score_device_residual(platform, &dev, &preprocessed, false))
}

fn score_device_residual(
    platform: Platform,
    dev: &DeviceConfig,
    preprocessed: &str,
    ignore_dormant: bool,
) -> TrialScore {
    let total_lines = count_effective_lines(preprocessed);
    let mut residual_lines = 0_usize;
    let mut affecting_unknowns = 0_usize;
    for (id, node) in dev.residual.tree.arena.iter() {
        if node.parent.is_some()
            && node.is_leaf()
            && (!ignore_dormant || !dev.residual.is_dormant_lineage(id))
        {
            residual_lines += 1;
            let lower = node.text.trim().to_ascii_lowercase();
            if is_affecting_keyword(&lower) {
                affecting_unknowns += 1;
            }
        }
    }
    #[allow(clippy::cast_precision_loss)]
    let residual_ratio = (residual_lines as f64 / total_lines as f64).min(1.0);
    TrialScore {
        platform,
        residual_lines,
        total_lines,
        residual_ratio,
        affecting_unknowns,
    }
}

fn bounded_line_sample(raw_text: &str, max_lines: usize) -> (&str, bool) {
    let mut lines_seen = 0_usize;
    for (idx, b) in raw_text.bytes().enumerate() {
        if b == b'\n' {
            lines_seen += 1;
            if lines_seen == max_lines {
                let end = idx + 1;
                return (&raw_text[..end], end < raw_text.len());
            }
        }
    }
    (raw_text, false)
}

fn lower_for_platform(
    platform: Platform,
    raw_text: &str,
    opts: LoweringOptions,
) -> Option<(DeviceConfig, String)> {
    let codec = codec_for_platform(platform)?;
    let preprocessed = preprocess_config_text(platform, raw_text);
    let tree = Tree::from_str(platform, &preprocessed).ok()?;
    let device = if opts.retain_residual {
        lower_tree_with_codec_opts(&tree, codec, opts).ok()?
    } else {
        lower_tree_model_only_with_codec_opts(tree, codec, opts).ok()?
    };
    let device = if opts.retain_provenance {
        device.with_raw_source(None, raw_text)
    } else {
        device
    };
    Some((device, preprocessed))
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
        let (confidence, reason) = if hint.is_some() {
            (DetectionConfidence::High, "hint_verified")
        } else {
            (fast.confidence, fast.reason)
        };
        return BestFitDetection::from_score(score, confidence, reason, false);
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

    if let Some(winner) = best {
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
        BestFitDetection::from_score(winner, confidence, reason, true)
    } else {
        let total_lines = count_effective_lines(text);
        BestFitDetection {
            platform: initial_platform,
            confidence: DetectionConfidence::Low,
            reason: "trial_load_parse_failed",
            residual_lines: total_lines,
            total_lines,
            residual_ratio: 1.0,
            affecting_unknowns: 0,
            used_trial_load: true,
        }
    }
}

/// Detects the best-fit platform for `raw_text` and returns the lowered
/// [`DeviceConfig`] without discarding and re-lowering the winning candidate.
///
/// - When fast signature detection achieves [`DetectionConfidence::High`],
///   `raw_text` is lowered once with `opts`. If residuals are retained and the
///   residual ratio is at or below [`HIGH_RESIDUAL_RATIO_THRESHOLD`] (or if
///   `opts.retain_residual` is `false`), the lowered device is returned
///   immediately.
/// - Otherwise, candidates from [`BEST_FIT_SHORTLIST`] are ranked using
///   [`LoweringMode::ForwardingOnly`] on a bounded sample of up to
///   [`BEST_FIT_SAMPLE_LINES`] lines; the winning [`DeviceConfig`] is reused
///   directly when the sample covers the entire input and `opts` matches
///   `ForwardingOnly`, or lowered once on the full input with `opts`.
///
/// Returns `None` if `raw_text` is empty/whitespace-only or if no candidate
/// platform can parse and lower it.
#[must_use]
pub fn detect_platform_best_fit_with_device(
    raw_text: &str,
    opts: LoweringOptions,
) -> Option<(PlatformDetection, DeviceConfig)> {
    if raw_text.trim().is_empty() {
        return None;
    }

    let fast = detect_platform_with_confidence(raw_text);
    let mut initial_full: Option<DeviceConfig> = None;

    if fast.confidence == DetectionConfidence::High
        && let Some((dev, preprocessed)) = lower_for_platform(fast.platform, raw_text, opts)
    {
        if !opts.retain_residual {
            return Some((fast, dev));
        }
        let score = score_device_residual(
            fast.platform,
            &dev,
            &preprocessed,
            opts.mode == LoweringMode::ForwardingOnly,
        );
        if score.residual_ratio <= HIGH_RESIDUAL_RATIO_THRESHOLD {
            return Some((fast, dev));
        }
        initial_full = Some(dev);
    }

    let (sample, was_truncated) = bounded_line_sample(raw_text, BEST_FIT_SAMPLE_LINES);
    let trial_opts = LoweringOptions::forwarding_only();
    let can_reuse_trial = !was_truncated && opts == trial_opts;

    let mut best: Option<(TrialScore, Option<DeviceConfig>)> = None;
    let candidates = std::iter::once(fast.platform).chain(
        BEST_FIT_SHORTLIST
            .iter()
            .copied()
            .filter(|&cand| cand != fast.platform),
    );

    for cand in candidates {
        if let Some((dev, preprocessed)) = lower_for_platform(cand, sample, trial_opts) {
            let score = score_device_residual(cand, &dev, &preprocessed, true);
            let is_better = best
                .as_ref()
                .is_none_or(|(prev, _)| is_better_score(score, *prev));
            if is_better {
                let retained = can_reuse_trial.then_some(dev);
                best = Some((score, retained));
            }
        }
    }

    let (winner, trial_device) = best?;
    let switched = winner.platform != fast.platform;
    let confidence = if switched || winner.residual_ratio <= HIGH_RESIDUAL_RATIO_THRESHOLD {
        DetectionConfidence::High
    } else {
        fast.confidence
    };
    let reason = if switched {
        "best_fit_trial_load"
    } else {
        fast.reason
    };
    let detection = PlatformDetection {
        platform: winner.platform,
        confidence,
        reason,
    };

    let device = if !switched && let Some(dev) = initial_full {
        dev
    } else if let Some(dev) = trial_device {
        dev
    } else {
        lower_for_platform(winner.platform, raw_text, opts)?.0
    };

    Some((detection, device))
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
        let stripped = r"hostname leaf-stripped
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
";
        let bf = detect_platform_best_fit(stripped, Some(Platform::CiscoIos));
        assert_eq!(bf.platform, Platform::AristaEos);
        assert!(bf.used_trial_load);
        assert!(bf.residual_ratio < 0.20);
    }
}
