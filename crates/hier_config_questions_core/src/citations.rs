//! Deterministic source-configuration stanza citation resolver and BGP/RIB
//! winning-reason helpers ("Show Your Work" provenance).
//!
//! Resolves exact 1-based `(line_start, line_end, vendor_stanza)` citations
//! across multi-vendor CLI formats (Cisco IOS/NX-OS/XR, Arista EOS, Juniper
//! Junos hierarchical `{}` and `set`, `FortiOS` `config/edit/next/end`, PAN-OS,
//! and `VyOS`) with zero panics and zero unsafe code.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{BuildHasher, Hasher};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use hier_config_control_plane::BgpRoute;
use hier_config_dataplane::{Dataplane, Trace, TraceHop, TraceHopStep};
pub use hier_config_ir::ConfigCitation;
use hier_config_ir::{IpPrefix, Ipv4Prefix, NatDirection, NeutralConfig};
use hier_config_route_arena::{FibAction, RibRoute, RouteProtocol};
use hier_config_topology::NetworkSnapshot;
use serde::{Deserialize, Serialize};

use crate::answer::AnswerValue;

/// Maximum number of lines included in a single extracted vendor stanza preview
/// before capping to avoid multi-megabyte payloads on huge un-narrowed blocks.
const MAX_STANZA_LINES: usize = 40;

/// Number of [`CitationKind`] enum variants for fixed-size memo buckets.
const CITATION_KIND_COUNT: usize = 12;

#[derive(Default, Clone, Copy, Debug)]
struct FastBuildHasher;

struct FastHasher(u64);

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHasher(0)
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        for &b in bytes {
            h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
        self.0 = h;
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.0 = (self.0.rotate_left(5) ^ u64::from(i)).wrapping_mul(0x517c_c1b7_2722_0a95);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

/// Semantic construct kind targeted by [`resolve_stanza_citation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CitationKind {
    /// IPv4/IPv6 ACL or firewall filter (and optional rule/sequence/term).
    Acl,
    /// Stateful security-zone policy rule.
    ZonePolicy,
    /// Source/destination NAT rule, pool, or VIP.
    NatRule,
    /// Policy-Based Routing (`route-map`, Junos FBF filter, `FortiOS` router policy).
    PbrPolicy,
    /// Static IPv4/IPv6 route entry.
    StaticRoute,
    /// BGP neighbor configuration stanza.
    BgpNeighbor,
    /// BGP route-map, policy-statement, or prefix-list.
    BgpPolicy,
    /// OSPF / `OSPFv3` routing process stanza.
    OspfProcess,
    /// IS-IS routing process stanza.
    IsisProcess,
    /// Interface configuration stanza.
    Interface,
    /// VRF / routing-instance configuration stanza.
    Vrf,
    /// Generic fallback search by identifier/detail.
    Generic,
}

impl CitationKind {
    /// Canonical `snake_case` identifier for this construct kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Acl => "acl",
            Self::ZonePolicy => "zone_policy",
            Self::NatRule => "nat_rule",
            Self::PbrPolicy => "pbr_policy",
            Self::StaticRoute => "static_route",
            Self::BgpNeighbor => "bgp_neighbor",
            Self::BgpPolicy => "bgp_policy",
            Self::OspfProcess => "ospf_process",
            Self::IsisProcess => "isis_process",
            Self::Interface => "interface",
            Self::Vrf => "vrf",
            Self::Generic => "generic",
        }
    }

    const fn ordinal(self) -> usize {
        match self {
            Self::Acl => 0,
            Self::ZonePolicy => 1,
            Self::NatRule => 2,
            Self::PbrPolicy => 3,
            Self::StaticRoute => 4,
            Self::BgpNeighbor => 5,
            Self::BgpPolicy => 6,
            Self::OspfProcess => 7,
            Self::IsisProcess => 8,
            Self::Interface => 9,
            Self::Vrf => 10,
            Self::Generic => 11,
        }
    }
}

/// Converts a [`ConfigCitation`] into a structured [`AnswerValue::Map`] suitable
/// for embedding in `AnswerTable` columns.
#[must_use]
pub fn citation_to_answer_value(citation: &ConfigCitation) -> AnswerValue {
    let mut obj = BTreeMap::new();
    obj.insert(
        "device".to_string(),
        AnswerValue::String(citation.device.clone()),
    );
    if let Some(file) = &citation.source_file {
        obj.insert("source_file".to_string(), AnswerValue::String(file.clone()));
    }
    obj.insert(
        "line_start".to_string(),
        AnswerValue::Int(i64::try_from(citation.line_start).unwrap_or(i64::MAX)),
    );
    obj.insert(
        "line_end".to_string(),
        AnswerValue::Int(i64::try_from(citation.line_end).unwrap_or(i64::MAX)),
    );
    obj.insert(
        "location".to_string(),
        AnswerValue::String(citation.format_location()),
    );
    obj.insert(
        "stanza".to_string(),
        AnswerValue::String(citation.stanza.clone()),
    );
    AnswerValue::Map(obj)
}

/// Computes the exact RFC 4271 / vendor BGP best-path tie-breaker reason code
/// explaining why `best` beat `backups` (or `"sole_candidate"` when no backup
/// candidates exist).
///
/// Returned codes:
/// - `"weight"`
/// - `"local_pref"`
/// - `"locally_originated"`
/// - `"as_path_len"`
/// - `"origin"`
/// - `"med"`
/// - `"ebgp_over_ibgp"`
/// - `"igp_metric"`
/// - `"router_id"`
/// - `"cluster_list_len"`
/// - `"peer_address"`
/// - `"sole_candidate"`
#[must_use]
pub fn compute_bgp_winning_reason(best: &BgpRoute, backups: &[BgpRoute]) -> &'static str {
    let mut best_decider: Option<(u8, &'static str)> = None;
    for cand in backups {
        if cand == best {
            continue;
        }
        let (rank, reason) = bgp_pair_tie_break_reason(best, cand);
        // The closest runner-up is the one that survived furthest down the
        // BGP decision process (highest rank).
        if best_decider.is_none_or(|(prev_rank, _)| rank > prev_rank) {
            best_decider = Some((rank, reason));
        }
    }
    best_decider.map_or("sole_candidate", |(_, reason)| reason)
}

/// Computes the RFC 4271 BGP winning reason using live IGP next-hop costs from `dataplane`.
#[must_use]
pub fn compute_bgp_winning_reason_in_dataplane(
    best: &BgpRoute,
    backups: &[BgpRoute],
    dataplane: &Dataplane,
    node: &str,
    vrf: &str,
) -> &'static str {
    let best_igp = lookup_igp_metric(dataplane, node, vrf, best.next_hop);
    let mut best_decider: Option<(u8, &'static str)> = None;
    for cand in backups {
        if cand == best {
            continue;
        }
        let cand_igp = if cand.next_hop == best.next_hop {
            best_igp
        } else {
            lookup_igp_metric(dataplane, node, vrf, cand.next_hop)
        };
        let (rank, reason) =
            bgp_pair_tie_break_reason_with_context(best, cand, best_igp, cand_igp, 0, 0);
        if best_decider.is_none_or(|(prev_rank, _)| rank > prev_rank) {
            best_decider = Some((rank, reason));
        }
    }
    best_decider.map_or("sole_candidate", |(_, reason)| reason)
}

/// Compares `winner` against `loser` along the exact RFC 4271 10-step BGP best-path
/// decision chain and returns `(decision_step_rank, reason_code)`:
///
/// 1. `"weight"`
/// 2. `"local_pref"`
/// 3. `"locally_originated"`
/// 4. `"as_path_len"`
/// 5. `"origin"`
/// 6. `"med"`
/// 7. `"ebgp_over_ibgp"`
/// 8. `"igp_metric"`
/// 9. `"router_id"`
/// 10. `"cluster_list_len"`
/// 11. `"peer_address"`
#[must_use]
pub fn bgp_pair_tie_break_reason(winner: &BgpRoute, loser: &BgpRoute) -> (u8, &'static str) {
    bgp_pair_tie_break_reason_with_context(winner, loser, None, None, 0, 0)
}

/// Compares `winner` against `loser` along the exact RFC 4271 BGP best-path
/// decision chain with optional explicit IGP next-hop metrics and route-reflector
/// cluster-list lengths.
#[must_use]
pub fn bgp_pair_tie_break_reason_with_context(
    winner: &BgpRoute,
    loser: &BgpRoute,
    winner_igp_metric: Option<u32>,
    loser_igp_metric: Option<u32>,
    winner_cluster_len: usize,
    loser_cluster_len: usize,
) -> (u8, &'static str) {
    if winner.weight != loser.weight {
        return (1, "weight");
    }
    if winner.local_preference != loser.local_preference {
        return (2, "local_pref");
    }
    if winner.locally_originated != loser.locally_originated {
        return (3, "locally_originated");
    }
    if winner.as_path.len() != loser.as_path.len() {
        return (4, "as_path_len");
    }
    if winner.origin != loser.origin {
        return (5, "origin");
    }
    if winner.med != loser.med {
        return (6, "med");
    }
    if winner.is_ebgp != loser.is_ebgp {
        return (7, "ebgp_over_ibgp");
    }
    match (winner_igp_metric, loser_igp_metric) {
        (Some(w), Some(l)) => {
            if w != l {
                return (8, "igp_metric");
            }
        }
        (Some(_), None) | (None, Some(_)) => {
            return (8, "igp_metric");
        }
        (None, None) => {
            if winner.next_hop != loser.next_hop {
                return (8, "igp_metric");
            }
        }
    }
    if winner.origin_router_id != loser.origin_router_id {
        return (9, "router_id");
    }
    if winner_cluster_len != loser_cluster_len {
        return (10, "cluster_list_len");
    }
    if winner.peer_ip != loser.peer_ip {
        return (11, "peer_address");
    }
    (8, "igp_metric")
}

fn lookup_igp_metric(
    dataplane: &Dataplane,
    node: &str,
    vrf: &str,
    next_hop: IpAddr,
) -> Option<u32> {
    let packed = dataplane.packed_ribs().get(node)?.get(vrf)?;
    let arena = dataplane.route_arena().as_ref();
    let (_, entries) =
        crate::batfish_questions::longest_prefix_match_packed(packed, arena, next_hop)?;
    entries
        .iter()
        .map(|entry| packed.decode_metric_tag(*entry).0)
        .min()
}

/// Computes a structured winning-reason code for a RIB route entry.
#[must_use]
pub fn compute_rib_winning_reason(
    route: &RibRoute,
    dataplane: &Dataplane,
    node: &str,
    vrf: &str,
) -> &'static str {
    match route.protocol {
        RouteProtocol::Ebgp | RouteProtocol::Ibgp | RouteProtocol::EvpnType5 => {
            if let Some(best) = dataplane
                .bgp_routes(node, vrf)
                .and_then(|m| m.get(&route.prefix))
            {
                let backups = dataplane
                    .backup_bgp_routes(node, vrf)
                    .and_then(|m| m.get(&route.prefix))
                    .map_or(&[][..], Vec::as_slice);
                let reason =
                    compute_bgp_winning_reason_in_dataplane(best, backups, dataplane, node, vrf);
                if reason != "sole_candidate" {
                    return reason;
                }
            }
            "admin_distance"
        }
        RouteProtocol::Ospf
        | RouteProtocol::OspfInterArea
        | RouteProtocol::OspfE1
        | RouteProtocol::OspfE2
        | RouteProtocol::IsisL1
        | RouteProtocol::IsisL2
        | RouteProtocol::EigrpInternal
        | RouteProtocol::EigrpExternal
        | RouteProtocol::Rip => "igp_metric",
        RouteProtocol::Connected | RouteProtocol::Static => "admin_distance",
    }
}

// ---------------------------------------------------------------------------
// Sandboxed source loading & indexed zero-alloc CitationIndex / CitationCache
// ---------------------------------------------------------------------------

fn load_confined_file(file_path: &str, allowed_root: Option<&Path>) -> Option<String> {
    let raw_path = Path::new(file_path);
    if let Some(root) = allowed_root {
        let canonical_root = std::fs::canonicalize(root).ok()?;
        let candidate = if raw_path.is_absolute() {
            raw_path.to_path_buf()
        } else {
            canonical_root.join(raw_path)
        };
        let canonical_path = std::fs::canonicalize(&candidate).ok()?;
        if !canonical_path.starts_with(&canonical_root) {
            return None;
        }
        std::fs::read_to_string(canonical_path).ok()
    } else {
        if raw_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return None;
        }
        let canonical_path = std::fs::canonicalize(raw_path).ok()?;
        std::fs::read_to_string(canonical_path).ok()
    }
}

/// Loads `(source_file, raw_text)` for `device` from `snapshot` without panicking,
/// confining any disk fallback read to `allowed_root` when provided.
#[must_use]
pub fn device_raw_source_confined<'a>(
    snapshot: &'a NetworkSnapshot,
    device: &str,
    allowed_root: Option<&Path>,
) -> Option<(Option<String>, Cow<'a, str>)> {
    if let Some(dev) = snapshot.device(device)
        && let Some(prov) = dev.provenance.as_deref()
        && let Some(raw) = prov.raw_config.as_deref()
    {
        let file = prov
            .source_file
            .clone()
            .or_else(|| snapshot.device_source(device).map(|s| s.file_path.clone()));
        return Some((file, Cow::Borrowed(raw)));
    }
    if let Some(src) = snapshot.device_source(device)
        && let Some(text) = load_confined_file(&src.file_path, allowed_root)
    {
        return Some((Some(src.file_path.clone()), Cow::Owned(text)));
    }
    None
}

/// Loads `(source_file, raw_text)` for `device` from `snapshot` without panicking.
///
/// Prefers in-memory `DeviceConfig::provenance.raw_config` when present, then
/// falls back to reading `NetworkSnapshot::device_source(device).file_path`
/// (rejecting `..` traversal components).
#[must_use]
pub fn device_raw_source<'a>(
    snapshot: &'a NetworkSnapshot,
    device: &str,
) -> Option<(Option<String>, Cow<'a, str>)> {
    device_raw_source_confined(snapshot, device, None)
}

#[derive(Debug, Default)]
struct SectionHeaders {
    acls: Box<[u32]>,
    zone_policies: Box<[u32]>,
    nat_rules: Box<[u32]>,
    pbr_policies: Box<[u32]>,
    static_routes: Box<[u32]>,
    bgp: Box<[u32]>,
    bgp_policies: Box<[u32]>,
    ospf: Box<[u32]>,
    isis: Box<[u32]>,
    interfaces: Box<[u32]>,
    vrfs: Box<[u32]>,
}

fn scan_line_starts(raw: &str) -> Box<[u32]> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() {
        return Box::default();
    }
    let mut starts = Vec::with_capacity((bytes.len() / 32).max(8));
    starts.push(0u32);
    for (pos, &b) in bytes.iter().enumerate() {
        if b == b'\n'
            && pos + 1 < bytes.len()
            && let Ok(next) = u32::try_from(pos + 1)
        {
            starts.push(next);
        }
    }
    starts.into_boxed_slice()
}

#[inline]
fn line_slice<'a>(raw: &'a str, line_starts: &[u32], idx: usize) -> Option<&'a str> {
    let start = usize::try_from(*line_starts.get(idx)?).ok()?;
    let end = line_starts
        .get(idx + 1)
        .and_then(|&next| usize::try_from(next).ok())
        .unwrap_or(raw.len());
    let slice = raw.get(start..end)?;
    let slice = slice.strip_suffix('\n').unwrap_or(slice);
    let slice = slice.strip_suffix('\r').unwrap_or(slice);
    Some(slice)
}

#[derive(Default)]
struct SectionHeaderBuilder {
    acls: Vec<u32>,
    zone_policies: Vec<u32>,
    nat_rules: Vec<u32>,
    pbr_policies: Vec<u32>,
    static_routes: Vec<u32>,
    bgp: Vec<u32>,
    bgp_policies: Vec<u32>,
    ospf: Vec<u32>,
    isis: Vec<u32>,
    interfaces: Vec<u32>,
    vrfs: Vec<u32>,
}

fn starts_with_any_ci(s: &str, prefixes: &[&str]) -> bool {
    prefixes.iter().any(|p| starts_with_ci(s, p))
}

fn eq_any_ci(s: &str, values: &[&str]) -> bool {
    values.iter().any(|v| eq_ci(s, v))
}

impl SectionHeaderBuilder {
    fn index_security_and_forwarding(&mut self, idx: u32, trimmed: &str) {
        if starts_with_any_ci(
            trimmed,
            &[
                "ip access-list ",
                "ipv6 access-list ",
                "ipv4 access-list ",
                "mac access-list ",
                "filter ",
                "set firewall ",
                "access-list ",
            ],
        ) {
            self.acls.push(idx);
        }
        if starts_with_any_ci(
            trimmed,
            &[
                "config firewall policy",
                "policy ",
                "set security policies ",
                "set rulebase security rules ",
                "zone-pair ",
                "policy-map type inspect ",
            ],
        ) {
            self.zone_policies.push(idx);
        }
        if starts_with_any_ci(
            trimmed,
            &[
                "config firewall vip",
                "config firewall ippool",
                "config firewall central-snat-map",
                "set security nat ",
                "rule ",
                "rule-set ",
                "ip nat ",
                "nat (",
                "nat ",
            ],
        ) {
            self.nat_rules.push(idx);
        }
        if starts_with_ci(trimmed, "route-map ")
            || starts_with_ci(trimmed, "policy-map type pbr ")
            || starts_with_ci(trimmed, "config router policy")
        {
            self.pbr_policies.push(idx);
        }
        if starts_with_any_ci(
            trimmed,
            &[
                "ip route ",
                "ipv6 route ",
                "set routing-options static route ",
                "set routing-instances ",
                "route ",
            ],
        ) || eq_any_ci(trimmed, &["config router static", "config router static6"])
        {
            self.static_routes.push(idx);
        }
    }

    fn index_routing_and_interfaces(&mut self, idx: u32, trimmed: &str) {
        if starts_with_any_ci(
            trimmed,
            &[
                "config neighbor",
                "set protocols bgp ",
                "set routing-instances ",
                "neighbor ",
                "router bgp ",
            ],
        ) || eq_any_ci(trimmed, &["config router bgp", "bgp {"])
        {
            self.bgp.push(idx);
        }
        if starts_with_any_ci(
            trimmed,
            &[
                "route-map ",
                "route-policy ",
                "ip prefix-list ",
                "ipv6 prefix-list ",
                "policy-statement ",
                "set policy-options ",
                "config router route-map",
            ],
        ) {
            self.bgp_policies.push(idx);
        }
        if starts_with_any_ci(
            trimmed,
            &["router ospf", "router ospfv3", "set protocols ospf"],
        ) || eq_any_ci(trimmed, &["config router ospf", "ospf {", "ospf3 {"])
        {
            self.ospf.push(idx);
        }
        if starts_with_ci(trimmed, "router isis")
            || eq_ci(trimmed, "isis {")
            || starts_with_ci(trimmed, "set protocols isis")
        {
            self.isis.push(idx);
        }
        if starts_with_ci(trimmed, "config system interface")
            || starts_with_ci(trimmed, "interface ")
            || starts_with_ci(trimmed, "set interfaces ")
            || eq_ci(trimmed, "interfaces {")
        {
            self.interfaces.push(idx);
        }
        if starts_with_any_ci(
            trimmed,
            &[
                "vrf definition ",
                "ip vrf ",
                "vrf instance ",
                "vrf context ",
                "vrf ",
                "set routing-instances ",
            ],
        ) || eq_ci(trimmed, "routing-instances {")
        {
            self.vrfs.push(idx);
        }
    }

    fn finish(self) -> SectionHeaders {
        SectionHeaders {
            acls: self.acls.into_boxed_slice(),
            zone_policies: self.zone_policies.into_boxed_slice(),
            nat_rules: self.nat_rules.into_boxed_slice(),
            pbr_policies: self.pbr_policies.into_boxed_slice(),
            static_routes: self.static_routes.into_boxed_slice(),
            bgp: self.bgp.into_boxed_slice(),
            bgp_policies: self.bgp_policies.into_boxed_slice(),
            ospf: self.ospf.into_boxed_slice(),
            isis: self.isis.into_boxed_slice(),
            interfaces: self.interfaces.into_boxed_slice(),
            vrfs: self.vrfs.into_boxed_slice(),
        }
    }
}

fn build_section_headers(raw: &str, line_starts: &[u32]) -> SectionHeaders {
    let mut builder = SectionHeaderBuilder::default();
    for idx in 0..line_starts.len() {
        let Some(line) = line_slice(raw, line_starts, idx) else {
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "!" {
            continue;
        }
        let Ok(idx_u32) = u32::try_from(idx) else {
            break;
        };
        builder.index_security_and_forwarding(idx_u32, trimmed);
        builder.index_routing_and_interfaces(idx_u32, trimmed);
    }
    builder.finish()
}

struct LineView<'a> {
    raw: &'a str,
    line_starts: &'a [u32],
    headers: &'a SectionHeaders,
}

impl<'a> LineView<'a> {
    #[inline]
    const fn len(&self) -> usize {
        self.line_starts.len()
    }

    #[inline]
    const fn is_empty(&self) -> bool {
        self.line_starts.is_empty()
    }

    #[inline]
    fn get(&self, idx: usize) -> Option<&'a str> {
        line_slice(self.raw, self.line_starts, idx)
    }

    #[inline]
    fn line(&self, idx: usize) -> &'a str {
        self.get(idx).unwrap_or("")
    }
}

type NoDetailMemoMap = HashMap<Box<str>, Option<ConfigCitation>, FastBuildHasher>;
type DetailedMemoMap =
    HashMap<(CitationKind, Box<str>, Box<str>), Option<ConfigCitation>, FastBuildHasher>;

#[derive(Debug)]
struct CitationMemo {
    no_detail: [NoDetailMemoMap; CITATION_KIND_COUNT],
    with_detail: DetailedMemoMap,
}

impl Default for CitationMemo {
    fn default() -> Self {
        Self {
            no_detail: std::array::from_fn(|_| HashMap::with_hasher(FastBuildHasher)),
            with_detail: HashMap::with_hasher(FastBuildHasher),
        }
    }
}

impl CitationMemo {
    fn len(&self) -> usize {
        self.no_detail.iter().map(HashMap::len).sum::<usize>() + self.with_detail.len()
    }
}

/// Thread-safe, zero-per-line-allocation indexed citation resolver for a single device's
/// raw configuration text.
///
/// Precomputes newline byte offsets (`line_starts: Box<[u32]>`) and section header line
/// indices once, and memoizes `(CitationKind, identifier, detail) -> Option<ConfigCitation>`
/// lookups so repeated queries (e.g. 10,000 BGP RIB routes referencing 20 neighbors)
/// resolve in `O(1)`.
#[derive(Debug)]
pub struct CitationIndex {
    device: String,
    source_file: Option<String>,
    raw: Arc<str>,
    line_starts: Box<[u32]>,
    headers: SectionHeaders,
    memo: Mutex<CitationMemo>,
}

impl CitationIndex {
    /// Builds a new [`CitationIndex`] over an owned `Arc<str>` raw configuration.
    #[must_use]
    pub fn new(device: impl Into<String>, source_file: Option<String>, raw: Arc<str>) -> Self {
        let line_starts = scan_line_starts(&raw);
        let headers = build_section_headers(&raw, &line_starts);
        Self {
            device: device.into(),
            source_file,
            raw,
            line_starts,
            headers,
            memo: Mutex::new(CitationMemo::default()),
        }
    }

    /// Builds a new [`CitationIndex`] from a borrowed `&str` raw configuration.
    #[must_use]
    pub fn from_text(device: impl Into<String>, source_file: Option<String>, raw: &str) -> Self {
        Self::new(device, source_file, Arc::<str>::from(raw))
    }

    /// Returns the device name this index belongs to.
    #[must_use]
    pub fn device(&self) -> &str {
        &self.device
    }

    /// Returns the source file path associated with this index, if any.
    #[must_use]
    pub fn source_file(&self) -> Option<&str> {
        self.source_file.as_deref()
    }

    /// Returns the raw configuration text.
    #[must_use]
    pub fn raw_text(&self) -> &str {
        &self.raw
    }

    /// Returns the total number of indexed lines.
    #[must_use]
    pub const fn line_count(&self) -> usize {
        self.line_starts.len()
    }

    /// Returns the 0-based line slice at `idx` without allocating.
    #[must_use]
    pub fn line(&self, idx: usize) -> Option<&str> {
        line_slice(&self.raw, &self.line_starts, idx)
    }

    /// Returns the number of memoized `(kind, identifier, detail)` entries cached so far.
    #[must_use]
    pub fn memo_len(&self) -> usize {
        self.memo.lock().map_or(0, |guard| guard.len())
    }

    #[inline]
    fn view(&self) -> LineView<'_> {
        LineView {
            raw: &self.raw,
            line_starts: &self.line_starts,
            headers: &self.headers,
        }
    }

    /// Resolves and memoizes a [`ConfigCitation`] for `(kind, identifier, detail)`.
    #[must_use]
    pub fn resolve(
        &self,
        kind: CitationKind,
        identifier: &str,
        detail: Option<&str>,
    ) -> Option<ConfigCitation> {
        if self.line_starts.is_empty() {
            return None;
        }
        let id = identifier.trim();
        let det = detail.map(str::trim).filter(|s| !s.is_empty());

        if let Ok(guard) = self.memo.lock() {
            if let Some(d) = det {
                if let Some(hit) =
                    guard
                        .with_detail
                        .get(&(kind, Box::<str>::from(id), Box::<str>::from(d)))
                {
                    return hit.clone();
                }
            } else if let Some(hit) = guard.no_detail[kind.ordinal()].get(id) {
                return hit.clone();
            }
        }

        let resolved = resolve_with_view(
            &self.device,
            self.source_file.as_deref(),
            &self.view(),
            kind,
            id,
            det,
        );

        if let Ok(mut guard) = self.memo.lock() {
            if let Some(d) = det {
                guard.with_detail.insert(
                    (kind, Box::<str>::from(id), Box::<str>::from(d)),
                    resolved.clone(),
                );
            } else {
                guard.no_detail[kind.ordinal()].insert(Box::<str>::from(id), resolved.clone());
            }
        }

        resolved
    }

    /// Resolves the 1-based line number of a hierarchical configuration lineage
    /// (e.g. `&["router bgp 65001", "neighbor 192.0.2.2 remote-as 65002"]`).
    #[must_use]
    pub fn find_lineage_line(&self, lineage: &[&str]) -> Option<usize> {
        let view = self.view();
        if view.is_empty() || lineage.is_empty() {
            return None;
        }
        let mut search_start = 0usize;
        let mut search_end = view.len().saturating_sub(1);
        let mut last_matched: Option<usize> = None;

        for &raw_seg in lineage {
            let seg = raw_seg.trim();
            if seg.is_empty() {
                continue;
            }
            let found = (search_start..=search_end).find(|&idx| {
                let line = view.line(idx).trim();
                eq_ci(line, seg)
                    || starts_with_ci(line, seg)
                        && line
                            .as_bytes()
                            .get(seg.len())
                            .is_none_or(|&b| b.is_ascii_whitespace() || matches!(b, b'{' | b';'))
            });
            if let Some(idx) = found {
                last_matched = Some(idx);
                let block_end = extract_block_end(&view, idx);
                search_start = (idx + 1).min(view.len().saturating_sub(1));
                search_end = block_end.min(view.len().saturating_sub(1));
            } else {
                last_matched = None;
                break;
            }
        }

        if let Some(idx) = last_matched {
            return Some(idx + 1);
        }

        // Fallback for flat `set ...` configs: locate the leaf segment directly.
        let leaf = lineage
            .iter()
            .rev()
            .map(|s| s.trim())
            .find(|s| !s.is_empty())?;
        (0..view.len())
            .find(|&idx| contains_ci(view.line(idx), leaf))
            .map(|idx| idx + 1)
    }
}

/// Per-snapshot / per-query thread-safe cache of per-device [`CitationIndex`] instances.
///
/// Guarantees at most **one** disk read per device when `prov.raw_config` is `None`
/// and confines disk fallback reads to `allowed_root` when configured.
#[derive(Debug, Default)]
pub struct CitationCache {
    allowed_root: Option<PathBuf>,
    devices: Mutex<HashMap<String, Option<Arc<CitationIndex>>, FastBuildHasher>>,
}

impl CitationCache {
    /// Creates an empty [`CitationCache`] without an explicit snapshot root restriction
    /// (still rejecting `..` parent-directory traversal on disk reads).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            allowed_root: None,
            devices: Mutex::new(HashMap::with_hasher(FastBuildHasher)),
        }
    }

    /// Creates an empty [`CitationCache`] that confines all disk fallback reads of
    /// `DeviceSource::file_path` to `allowed_root` after canonicalization.
    #[must_use]
    pub fn with_allowed_root(allowed_root: impl Into<PathBuf>) -> Self {
        Self {
            allowed_root: Some(allowed_root.into()),
            devices: Mutex::new(HashMap::with_hasher(FastBuildHasher)),
        }
    }

    /// Returns the configured snapshot root confinement directory, if any.
    #[must_use]
    pub fn allowed_root(&self) -> Option<&Path> {
        self.allowed_root.as_deref()
    }

    /// Returns the number of devices currently cached (including negative entries).
    #[must_use]
    pub fn device_count(&self) -> usize {
        self.devices.lock().map_or(0, |g| g.len())
    }

    /// Returns or lazily builds the [`CitationIndex`] for `device` in `snapshot`.
    #[must_use]
    pub fn index_for(
        &self,
        snapshot: &NetworkSnapshot,
        device: &str,
    ) -> Option<Arc<CitationIndex>> {
        if let Ok(guard) = self.devices.lock()
            && let Some(cached) = guard.get(device)
        {
            return cached.clone();
        }

        let loaded = device_raw_source_confined(snapshot, device, self.allowed_root.as_deref())
            .map(|(source_file, raw_cow)| {
                let raw_arc: Arc<str> = match raw_cow {
                    Cow::Borrowed(s) => Arc::<str>::from(s),
                    Cow::Owned(s) => Arc::<str>::from(s),
                };
                Arc::new(CitationIndex::new(device, source_file, raw_arc))
            });

        if let Ok(mut guard) = self.devices.lock() {
            return guard.entry(device.to_string()).or_insert(loaded).clone();
        }
        loaded
    }

    /// Resolves a [`ConfigCitation`] for `device` using the cached [`CitationIndex`].
    #[must_use]
    pub fn resolve(
        &self,
        snapshot: &NetworkSnapshot,
        device: &str,
        kind: CitationKind,
        identifier: &str,
        detail: Option<&str>,
    ) -> Option<ConfigCitation> {
        self.index_for(snapshot, device)?
            .resolve(kind, identifier, detail)
    }

    /// Resolves the best matching [`ConfigCitation`] for an installed [`RibRoute`]
    /// using the cached [`CitationIndex`].
    #[must_use]
    pub fn resolve_route(
        &self,
        snapshot: &NetworkSnapshot,
        node: &str,
        prefix: IpPrefix,
        route: &RibRoute,
    ) -> Option<ConfigCitation> {
        let prefix_str = prefix.to_string();
        match route.protocol {
            RouteProtocol::Static => {
                self.resolve(snapshot, node, CitationKind::StaticRoute, &prefix_str, None)
            }
            RouteProtocol::Ebgp | RouteProtocol::Ibgp | RouteProtocol::EvpnType5 => {
                let nh = match &route.next_hop {
                    hier_config_route_arena::RibNextHop::Ip { address }
                    | hier_config_route_arena::RibNextHop::InterfaceAndIp { address, .. } => {
                        Some(address.to_string())
                    }
                    _ => None,
                };
                if let Some(peer_ip) = nh.as_deref()
                    && let Some(c) =
                        self.resolve(snapshot, node, CitationKind::BgpNeighbor, peer_ip, None)
                {
                    return Some(c);
                }
                self.resolve(snapshot, node, CitationKind::BgpNeighbor, "", None)
            }
            RouteProtocol::Ospf
            | RouteProtocol::OspfInterArea
            | RouteProtocol::OspfE1
            | RouteProtocol::OspfE2 => {
                self.resolve(snapshot, node, CitationKind::OspfProcess, "", None)
            }
            RouteProtocol::IsisL1 | RouteProtocol::IsisL2 => {
                self.resolve(snapshot, node, CitationKind::IsisProcess, "", None)
            }
            RouteProtocol::Connected => {
                if let hier_config_route_arena::RibNextHop::Connected { interface: iface }
                | hier_config_route_arena::RibNextHop::Interface { interface: iface }
                | hier_config_route_arena::RibNextHop::InterfaceAndIp {
                    interface: iface,
                    ..
                } = &route.next_hop
                {
                    self.resolve(snapshot, node, CitationKind::Interface, iface, None)
                } else {
                    None
                }
            }
            RouteProtocol::EigrpInternal | RouteProtocol::EigrpExternal | RouteProtocol::Rip => {
                None
            }
        }
    }

    /// Resolves all deduplicated [`ConfigCitation`]s along `trace`, tracking post-DNAT
    /// and post-VIP `active_dst_ip` across hops.
    #[must_use]
    pub fn citations_for_trace(
        &self,
        snapshot: &NetworkSnapshot,
        dataplane: Option<&Dataplane>,
        trace: &Trace,
        dst_ip: Option<IpAddr>,
    ) -> Vec<ConfigCitation> {
        let mut seen: BTreeSet<(String, usize, usize)> = BTreeSet::new();
        let mut out = Vec::new();
        let mut active_dst_ip = dst_ip;
        for hop in &trace.hops {
            for cit in
                self.citations_for_trace_hop_mut(snapshot, dataplane, hop, &mut active_dst_ip)
            {
                if seen.insert((cit.device.clone(), cit.line_start, cit.line_end)) {
                    out.push(cit);
                }
            }
        }
        out
    }

    /// Resolves deduplicated [`ConfigCitation`]s for a single [`TraceHop`], updating
    /// destination IP across intra-hop DNAT / VIP steps.
    #[must_use]
    pub fn citations_for_trace_hop(
        &self,
        snapshot: &NetworkSnapshot,
        dataplane: Option<&Dataplane>,
        hop: &TraceHop,
        dst_ip: Option<IpAddr>,
    ) -> Vec<ConfigCitation> {
        let mut active_dst_ip = dst_ip;
        self.citations_for_trace_hop_mut(snapshot, dataplane, hop, &mut active_dst_ip)
    }

    fn citations_for_trace_hop_mut(
        &self,
        snapshot: &NetworkSnapshot,
        dataplane: Option<&Dataplane>,
        hop: &TraceHop,
        active_dst_ip: &mut Option<IpAddr>,
    ) -> Vec<ConfigCitation> {
        let mut seen: BTreeSet<(String, usize, usize)> = BTreeSet::new();
        let mut out = Vec::new();
        for step in &hop.steps {
            if let Some(c) =
                self.citation_for_trace_step(snapshot, dataplane, &hop.node, step, active_dst_ip)
                && seen.insert((c.device.clone(), c.line_start, c.line_end))
            {
                out.push(c);
            }
        }
        out
    }

    fn citation_for_trace_step(
        &self,
        snapshot: &NetworkSnapshot,
        dataplane: Option<&Dataplane>,
        node: &str,
        step: &TraceHopStep,
        active_dst_ip: &mut Option<IpAddr>,
    ) -> Option<ConfigCitation> {
        match step {
            TraceHopStep::PermittedByIngressAcl {
                acl_name,
                matched_line,
            }
            | TraceHopStep::DeniedByIngressAcl {
                acl_name,
                matched_line,
            }
            | TraceHopStep::PermittedByEgressAcl {
                acl_name,
                matched_line,
            }
            | TraceHopStep::DeniedByEgressAcl {
                acl_name,
                matched_line,
            } => {
                let detail = matched_line.map(|idx| format!("index {}", idx + 1));
                self.resolve(
                    snapshot,
                    node,
                    CitationKind::Acl,
                    acl_name,
                    detail.as_deref(),
                )
            }
            TraceHopStep::PermittedByZonePolicy {
                rule_name: Some(rule),
                ..
            }
            | TraceHopStep::DeniedByZonePolicy {
                rule_name: Some(rule),
                ..
            } => self.resolve(snapshot, node, CitationKind::ZonePolicy, rule, None),
            TraceHopStep::Transformed {
                rule_name,
                direction,
                translated_ip,
                ..
            } => {
                let cit = self.resolve(snapshot, node, CitationKind::NatRule, rule_name, None);
                if matches!(direction, NatDirection::Destination) {
                    *active_dst_ip = Some(*translated_ip);
                }
                cit
            }
            TraceHopStep::LoadBalanced { member_ip, .. } => {
                *active_dst_ip = Some(*member_ip);
                None
            }
            TraceHopStep::PbrMatched {
                policy_name,
                sequence,
                entry_name,
                ..
            } => {
                let detail = entry_name
                    .clone()
                    .or_else(|| sequence.map(|s| s.to_string()));
                self.resolve(
                    snapshot,
                    node,
                    CitationKind::PbrPolicy,
                    policy_name,
                    detail.as_deref(),
                )
            }
            TraceHopStep::Routed { vrf, action } => {
                if let Some(dp) = dataplane
                    && let Some(ip) = *active_dst_ip
                    && let Some(rib) = dp.vrf_rib(node, vrf)
                    && let Some((prefix, routes)) = rib.longest_prefix_match(ip)
                    && let Some(winning) = routes.first()
                {
                    self.resolve_route(snapshot, node, prefix, winning)
                } else if let FibAction::NextVrf(next_vrf) = action {
                    self.resolve(snapshot, node, CitationKind::Vrf, next_vrf, None)
                } else {
                    None
                }
            }
            _ => None,
        }
    }
}

/// Deterministically resolves the exact 1-based `(line_start, line_end, stanza)`
/// citation for a configuration construct on `device` inside `snapshot`.
///
/// Returns `None` cleanly if `device` has no accessible raw config text or the
/// construct cannot be located. Never panics.
#[must_use]
pub fn resolve_stanza_citation(
    snapshot: &NetworkSnapshot,
    device: &str,
    kind: CitationKind,
    identifier: &str,
    detail: Option<&str>,
) -> Option<ConfigCitation> {
    let (source_file, raw_text) = device_raw_source(snapshot, device)?;
    resolve_stanza_in_text(
        device,
        source_file.as_deref(),
        &raw_text,
        kind,
        identifier,
        detail,
    )
}

/// Pure, zero-I/O stanza citation resolver over raw vendor configuration text.
#[must_use]
pub fn resolve_stanza_in_text(
    device: &str,
    source_file: Option<&str>,
    raw_text: &str,
    kind: CitationKind,
    identifier: &str,
    detail: Option<&str>,
) -> Option<ConfigCitation> {
    if raw_text.is_empty() {
        return None;
    }
    let line_starts = scan_line_starts(raw_text);
    if line_starts.is_empty() {
        return None;
    }
    let headers = build_section_headers(raw_text, &line_starts);
    let view = LineView {
        raw: raw_text,
        line_starts: &line_starts,
        headers: &headers,
    };
    let id = identifier.trim();
    let detail_trimmed = detail.map(str::trim).filter(|s| !s.is_empty());
    resolve_with_view(device, source_file, &view, kind, id, detail_trimmed)
}

fn resolve_with_view(
    device: &str,
    source_file: Option<&str>,
    view: &LineView<'_>,
    kind: CitationKind,
    id: &str,
    detail: Option<&str>,
) -> Option<ConfigCitation> {
    if view.is_empty() {
        return None;
    }
    let (start_idx, end_idx) = match kind {
        CitationKind::Acl => resolve_acl(view, id, detail),
        CitationKind::ZonePolicy => resolve_zone_policy(view, id, detail),
        CitationKind::NatRule => resolve_nat_rule(view, id, detail),
        CitationKind::PbrPolicy => resolve_pbr_policy(view, id, detail),
        CitationKind::StaticRoute => resolve_static_route(view, id, detail),
        CitationKind::BgpNeighbor => resolve_bgp_neighbor(view, id, detail),
        CitationKind::BgpPolicy => resolve_bgp_policy(view, id, detail),
        CitationKind::OspfProcess => resolve_ospf(view, id, detail),
        CitationKind::IsisProcess => resolve_isis(view, id, detail),
        CitationKind::Interface => resolve_interface(view, id, detail),
        CitationKind::Vrf => resolve_vrf(view, id, detail),
        CitationKind::Generic => resolve_generic(view, id, detail),
    }?;
    build_citation(device, source_file, view, start_idx, end_idx)
}

/// Resolves all deduplicated [`ConfigCitation`]s referenced along a concrete [`Trace`]
/// (ACL permits/denies, zone policies, NAT rewrites, PBR redirects, and winning RIB routes),
/// tracking post-DNAT and post-VIP `active_dst_ip` across hops.
#[must_use]
pub fn citations_for_trace(
    snapshot: &NetworkSnapshot,
    dataplane: Option<&Dataplane>,
    trace: &Trace,
    dst_ip: Option<IpAddr>,
) -> Vec<ConfigCitation> {
    let cache = CitationCache::new();
    cache.citations_for_trace(snapshot, dataplane, trace, dst_ip)
}

/// Resolves deduplicated [`ConfigCitation`]s for a single [`TraceHop`].
#[must_use]
pub fn citations_for_trace_hop(
    snapshot: &NetworkSnapshot,
    dataplane: Option<&Dataplane>,
    hop: &TraceHop,
    dst_ip: Option<IpAddr>,
) -> Vec<ConfigCitation> {
    let cache = CitationCache::new();
    cache.citations_for_trace_hop(snapshot, dataplane, hop, dst_ip)
}

/// Resolves the best matching [`ConfigCitation`] for an installed [`RibRoute`].
#[must_use]
pub fn resolve_route_citation(
    snapshot: &NetworkSnapshot,
    node: &str,
    prefix: IpPrefix,
    route: &RibRoute,
) -> Option<ConfigCitation> {
    let cache = CitationCache::new();
    cache.resolve_route(snapshot, node, prefix, route)
}

/// Hard cap on citations stored per domain or named-object key to keep explorer payloads compact.
const MAX_CITATIONS_PER_KEY: usize = 8;

/// Hard cap on named objects resolved per domain so single-device explorer loads stay `< 5 ms`.
const MAX_NAMED_ITEMS_PER_DOMAIN: usize = 64;

/// Hard cap on lines scanned during single-pass keyword indexing for neutral provenance.
const MAX_NEUTRAL_SCAN_LINES: usize = 50_000;

/// Resolves exact 1-based `(line_start, line_end)` source-configuration citations for
/// top-level [`NeutralConfig`] domains and named objects on `device` inside `snap`.
///
/// Returns an empty map cleanly when `device` does not exist or has no accessible raw
/// configuration text. Bounded per-device work guarantees `< 5 ms` explorer loads.
#[must_use]
pub fn resolve_device_neutral_citations(
    snap: &NetworkSnapshot,
    device: &str,
) -> BTreeMap<String, Vec<ConfigCitation>> {
    let Some(dev) = snap.device(device) else {
        return BTreeMap::new();
    };
    let Some((source_file, raw_text)) = device_raw_source(snap, device) else {
        return BTreeMap::new();
    };
    resolve_neutral_citations_in_text(device, source_file.as_deref(), &dev.neutral, &raw_text)
}

/// Pure, zero-I/O resolver mapping [`NeutralConfig`] domains and named objects to
/// deduplicated 1-based [`ConfigCitation`] spans over `raw_text`.
#[must_use]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub fn resolve_neutral_citations_in_text(
    device: &str,
    source_file: Option<&str>,
    neutral: &NeutralConfig,
    raw_text: &str,
) -> BTreeMap<String, Vec<ConfigCitation>> {
    if raw_text.is_empty() {
        return BTreeMap::new();
    }
    let index = CitationIndex::from_text(device, source_file.map(ToOwned::to_owned), raw_text);
    if index.line_count() == 0 {
        return BTreeMap::new();
    }
    let view = index.view();
    let mut out: BTreeMap<String, Vec<ConfigCitation>> = BTreeMap::new();

    // 1. Single-pass keyword scan for system, switching, overlays, services, management, qos, multicast.
    scan_neutral_keyword_spans(device, source_file, &view, neutral, &mut out);

    // 2. Interfaces domain + named interfaces (`interfaces:<ifname>`).
    for ifname in neutral.interfaces.keys().take(MAX_NAMED_ITEMS_PER_DOMAIN) {
        let cit = resolve_interface_with_fallback(&index, device, source_file, &view, ifname);
        if let Some(c) = cit {
            push_citation(&mut out, "interfaces", c.clone());
            push_citation(&mut out, &format!("interfaces:{ifname}"), c);
        }
    }

    // 3. VRFs domain + named VRFs (`vrfs:<vrf>`).
    for vrf in neutral.vrfs.keys().take(MAX_NAMED_ITEMS_PER_DOMAIN) {
        if let Some(c) = index.resolve(CitationKind::Vrf, vrf, None) {
            push_citation(&mut out, "vrfs", c.clone());
            push_citation(&mut out, &format!("vrfs:{vrf}"), c);
        }
    }

    // 4. Routing domain + BGP / OSPF / IS-IS / Static.
    for bgp in neutral
        .routing
        .bgp_processes
        .iter()
        .take(MAX_NAMED_ITEMS_PER_DOMAIN)
    {
        let asn = bgp.local_as;
        let cit = resolve_bgp_process_span(device, source_file, &view, asn)
            .or_else(|| index.resolve(CitationKind::BgpNeighbor, "", None));
        if let Some(c) = cit {
            push_citation(&mut out, "routing", c.clone());
            push_citation(&mut out, &format!("routing:bgp:{asn}"), c);
        }
    }
    if (!neutral.routing.ospf_processes.is_empty() || !neutral.routing.ospfv3_processes.is_empty())
        && let Some(c) = index.resolve(CitationKind::OspfProcess, "", None)
    {
        push_citation(&mut out, "routing", c.clone());
        push_citation(&mut out, "routing:ospf", c);
    }
    if !neutral.routing.isis_processes.is_empty()
        && let Some(c) = index.resolve(CitationKind::IsisProcess, "", None)
    {
        push_citation(&mut out, "routing", c.clone());
        push_citation(&mut out, "routing:isis", c);
    }
    for sr in neutral
        .routing
        .static_routes
        .iter()
        .take(MAX_CITATIONS_PER_KEY)
    {
        let prefix_str = sr.prefix.to_string();
        if let Some(c) = index.resolve(CitationKind::StaticRoute, &prefix_str, None) {
            push_citation(&mut out, "routing", c.clone());
            push_citation(&mut out, "routing:static", c);
        }
    }

    // 5. Security domain + ACLs, zone policies, NAT rules.
    if let Some(sec) = &neutral.security {
        for name in sec
            .ipv4_acls
            .keys()
            .chain(sec.ipv6_acls.keys())
            .chain(sec.l2_acls.keys())
            .take(MAX_NAMED_ITEMS_PER_DOMAIN)
        {
            if let Some(c) = index.resolve(CitationKind::Acl, name, None) {
                push_citation(&mut out, "security", c.clone());
                push_citation(&mut out, &format!("security:acl:{name}"), c);
            }
        }
        for rule in sec.zone_policies.iter().take(MAX_NAMED_ITEMS_PER_DOMAIN) {
            let name = rule.name.as_str();
            if !name.is_empty()
                && let Some(c) = index.resolve(CitationKind::ZonePolicy, name, None)
            {
                push_citation(&mut out, "security", c.clone());
                push_citation(&mut out, &format!("security:zone_policy:{name}"), c);
            }
        }
        for rule in sec.nat_rules.iter().take(MAX_NAMED_ITEMS_PER_DOMAIN) {
            let name = rule.name.as_str();
            if !name.is_empty()
                && let Some(c) = index.resolve(CitationKind::NatRule, name, None)
            {
                push_citation(&mut out, "security", c.clone());
                push_citation(&mut out, &format!("security:nat:{name}"), c);
            }
        }
    }

    // 6. Policy domain + route-maps, prefix-lists, community-lists.
    for name in neutral
        .policy
        .route_policies
        .keys()
        .take(MAX_NAMED_ITEMS_PER_DOMAIN)
    {
        if let Some(c) = index.resolve(CitationKind::BgpPolicy, name, None) {
            push_citation(&mut out, "policy", c.clone());
            push_citation(&mut out, &format!("policy:route_map:{name}"), c);
        }
    }
    for name in neutral
        .policy
        .prefix_lists
        .keys()
        .take(MAX_NAMED_ITEMS_PER_DOMAIN)
    {
        if let Some(c) = index.resolve(CitationKind::BgpPolicy, name, None) {
            push_citation(&mut out, "policy", c.clone());
            push_citation(&mut out, &format!("policy:prefix_list:{name}"), c);
        }
    }
    for name in neutral
        .policy
        .community_lists
        .keys()
        .take(MAX_NAMED_ITEMS_PER_DOMAIN)
    {
        if let Some(c) = index.resolve(CitationKind::Generic, name, None) {
            push_citation(&mut out, "policy", c.clone());
            push_citation(&mut out, &format!("policy:community_list:{name}"), c);
        }
    }

    // 7. Overlays domain + PBR policies.
    if let Some(ov) = &neutral.overlays {
        for name in ov.pbr_policies.keys().take(MAX_NAMED_ITEMS_PER_DOMAIN) {
            if let Some(c) = index.resolve(CitationKind::PbrPolicy, name, None) {
                push_citation(&mut out, "overlays", c.clone());
                push_citation(&mut out, &format!("overlays:pbr:{name}"), c);
            }
        }
    }

    // 8. Services & QoS named objects.
    if let Some(svc) = &neutral.services {
        for name in svc.qos_class_maps.keys().take(MAX_NAMED_ITEMS_PER_DOMAIN) {
            if let Some(c) =
                resolve_named_block_prefix(device, source_file, &view, &["class-map "], name)
            {
                push_citation(&mut out, "services", c.clone());
                push_citation(&mut out, "qos", c.clone());
                push_citation(&mut out, &format!("services:qos:{name}"), c);
            }
        }
        for name in svc.qos_policy_maps.keys().take(MAX_NAMED_ITEMS_PER_DOMAIN) {
            if let Some(c) =
                resolve_named_block_prefix(device, source_file, &view, &["policy-map "], name)
            {
                push_citation(&mut out, "services", c.clone());
                push_citation(&mut out, "qos", c.clone());
                push_citation(&mut out, &format!("services:qos:{name}"), c);
            }
        }
        for name in svc.virtual_servers.keys().take(MAX_NAMED_ITEMS_PER_DOMAIN) {
            if let Some(c) = index.resolve(CitationKind::Generic, name, None) {
                push_citation(&mut out, "services", c.clone());
                push_citation(&mut out, &format!("services:vip:{name}"), c);
            }
        }
        for name in svc.lb_pools.keys().take(MAX_NAMED_ITEMS_PER_DOMAIN) {
            if let Some(c) = index.resolve(CitationKind::Generic, name, None) {
                push_citation(&mut out, "services", c.clone());
                push_citation(&mut out, &format!("services:pool:{name}"), c);
            }
        }
    }

    out
}

fn push_citation(
    out: &mut BTreeMap<String, Vec<ConfigCitation>>,
    key: &str,
    citation: ConfigCitation,
) {
    let entry = out.entry(key.to_string()).or_default();
    if entry.len() >= MAX_CITATIONS_PER_KEY {
        return;
    }
    if entry
        .iter()
        .any(|c| c.line_start == citation.line_start && c.line_end == citation.line_end)
    {
        return;
    }
    entry.push(citation);
    entry.sort_by_key(|c| (c.line_start, c.line_end));
}

fn resolve_interface_with_fallback(
    index: &CitationIndex,
    device: &str,
    source_file: Option<&str>,
    view: &LineView<'_>,
    ifname: &str,
) -> Option<ConfigCitation> {
    if let Some(c) = index.resolve(CitationKind::Interface, ifname, None) {
        return Some(c);
    }
    // Junos logical unit fallback: `ge-0/0/0.0` -> `ge-0/0/0`.
    if let Some((base, _unit)) = ifname.split_once('.')
        && let Some(c) = index.resolve(CitationKind::Interface, base, None)
    {
        return Some(c);
    }
    // ProCurve / Aruba VLAN SVI fallback: `Vlan10` or `VLAN10` -> `vlan 10`.
    if let Some(rest) = strip_prefix_ci(ifname, "vlan")
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        return resolve_named_block_prefix(device, source_file, view, &["vlan "], rest);
    }
    None
}

fn resolve_bgp_process_span(
    device: &str,
    source_file: Option<&str>,
    view: &LineView<'_>,
    asn: u32,
) -> Option<ConfigCitation> {
    let asn_str = asn.to_string();
    for &idx_u32 in &view.headers.bgp {
        let idx = idx_u32 as usize;
        let trimmed = view.line(idx).trim();
        if starts_with_ci(trimmed, "router bgp ") && contains_token_ci(trimmed, &asn_str) {
            return build_citation(device, source_file, view, idx, extract_block_end(view, idx));
        }
    }
    for &idx_u32 in &view.headers.bgp {
        let idx = idx_u32 as usize;
        let trimmed = view.line(idx).trim();
        if eq_any_ci(trimmed, &["config router bgp", "bgp {"])
            || starts_with_ci(trimmed, "set protocols bgp ")
        {
            return build_citation(device, source_file, view, idx, extract_block_end(view, idx));
        }
    }
    None
}

fn resolve_named_block_prefix(
    device: &str,
    source_file: Option<&str>,
    view: &LineView<'_>,
    prefixes: &[&str],
    name: &str,
) -> Option<ConfigCitation> {
    let limit = view.len().min(MAX_NEUTRAL_SCAN_LINES);
    for idx in 0..limit {
        let trimmed = view.line(idx).trim();
        if prefixes.iter().any(|p| starts_with_ci(trimmed, p)) && contains_token_ci(trimmed, name) {
            return build_citation(device, source_file, view, idx, extract_block_end(view, idx));
        }
    }
    None
}

/// Single-pass bounded scanner for keyword-identified domains (`system`, `switching`,
/// `overlays`, `management:*`, `qos`, `multicast`).
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn scan_neutral_keyword_spans(
    device: &str,
    source_file: Option<&str>,
    view: &LineView<'_>,
    neutral: &NeutralConfig,
    out: &mut BTreeMap<String, Vec<ConfigCitation>>,
) {
    let limit = view.len().min(MAX_NEUTRAL_SCAN_LINES);
    let want_switching = neutral.switching.as_ref().is_some_and(|s| !s.is_empty());
    let want_overlays = neutral.overlays.as_ref().is_some_and(|o| !o.is_empty());
    let want_multicast = neutral.routing.multicast.is_some();
    let want_nac = neutral
        .services
        .as_ref()
        .is_some_and(|s| s.nac_global_enabled || !s.nac_user_roles.is_empty());
    let want_mgmt = neutral.management.as_ref().is_some_and(|m| !m.is_empty());

    for idx in 0..limit {
        let line = view.line(idx);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "!" || trimmed.starts_with('#') {
            continue;
        }
        // Only match top-level or Junos `set` lines to avoid spurious indented matches.
        let is_top_or_set = leading_spaces(line) == 0 || starts_with_ci(trimmed, "set ");
        if !is_top_or_set {
            continue;
        }

        // System domain.
        if (starts_with_any_ci(
            trimmed,
            &[
                "hostname ",
                "sysname ",
                "set system host-name ",
                "config system global",
            ],
        ) || eq_ci(trimmed, "system {"))
            && let Some(c) =
                build_citation(device, source_file, view, idx, extract_block_end(view, idx))
        {
            push_citation(out, "system", c);
        }

        // Switching domain (VLANs, STP, MLAG, LLDP).
        if want_switching {
            if starts_with_any_ci(trimmed, &["vlan ", "set vlans "]) || eq_ci(trimmed, "vlans {") {
                if let Some(c) =
                    build_citation(device, source_file, view, idx, extract_block_end(view, idx))
                {
                    push_citation(out, "switching", c.clone());
                    if let Some(rest) = strip_prefix_ci(trimmed, "vlan ")
                        && let Some(id_tok) = rest.split_whitespace().next()
                        && id_tok.bytes().all(|b| b.is_ascii_digit())
                    {
                        push_citation(out, &format!("switching:vlan:{id_tok}"), c);
                    }
                }
            } else if starts_with_any_ci(
                trimmed,
                &[
                    "spanning-tree",
                    "stp ",
                    "set protocols rstp",
                    "set protocols stp",
                    "set protocols mstp",
                ],
            ) {
                if let Some(c) =
                    build_citation(device, source_file, view, idx, extract_block_end(view, idx))
                {
                    push_citation(out, "switching", c.clone());
                    push_citation(out, "switching:stp", c);
                }
            } else if (starts_with_any_ci(trimmed, &["mlag ", "vpc domain "])
                || eq_ci(trimmed, "mlag configuration"))
                && let Some(c) =
                    build_citation(device, source_file, view, idx, extract_block_end(view, idx))
            {
                push_citation(out, "switching", c.clone());
                push_citation(out, "switching:mlag", c);
            }
        }

        // Overlays domain (VXLAN, MPLS, SRv6).
        if want_overlays
            && (starts_with_any_ci(
                trimmed,
                &[
                    "interface vxlan",
                    "interface nve",
                    "mpls ",
                    "segment-routing",
                    "set protocols mpls",
                ],
            ) || eq_any_ci(trimmed, &["mpls {", "segment-routing {"]))
            && let Some(c) =
                build_citation(device, source_file, view, idx, extract_block_end(view, idx))
        {
            push_citation(out, "overlays", c);
        }

        // Multicast domain.
        if want_multicast
            && starts_with_any_ci(
                trimmed,
                &[
                    "ip multicast-routing",
                    "ip pim ",
                    "router pim",
                    "set protocols pim",
                    "set protocols igmp",
                ],
            )
            && let Some(c) =
                build_citation(device, source_file, view, idx, extract_block_end(view, idx))
        {
            push_citation(out, "multicast", c.clone());
            push_citation(out, "routing", c);
        }

        // Management sub-sections (NTP, Syslog, DNS, AAA, SNMP, NAC).
        if want_mgmt || want_nac {
            let mgmt_sub: Option<&str> = if starts_with_any_ci(
                trimmed,
                &[
                    "ntp ",
                    "sntp ",
                    "timesync ",
                    "set system ntp",
                    "config system ntp",
                ],
            ) {
                Some("management:ntp")
            } else if starts_with_any_ci(
                trimmed,
                &["logging ", "set system syslog", "config log syslogd"],
            ) {
                Some("management:syslog")
            } else if starts_with_any_ci(
                trimmed,
                &[
                    "ip name-server",
                    "ip domain",
                    "dns ",
                    "set system name-server",
                    "set system domain-name",
                    "config system dns",
                ],
            ) {
                Some("management:dns")
            } else if starts_with_any_ci(
                trimmed,
                &[
                    "aaa port-access",
                    "dot1x ",
                    "authentication ",
                    "set protocols dot1x",
                ],
            ) {
                Some("management:nac")
            } else if starts_with_any_ci(
                trimmed,
                &[
                    "aaa ",
                    "tacacs-server",
                    "radius-server",
                    "username ",
                    "set system login",
                    "config user ",
                ],
            ) {
                Some("management:aaa")
            } else if starts_with_any_ci(
                trimmed,
                &["snmp-server", "snmp ", "set snmp ", "config system snmp"],
            ) || eq_ci(trimmed, "snmp {")
            {
                Some("management:snmp")
            } else {
                None
            };

            if let Some(sub_key) = mgmt_sub
                && let Some(c) =
                    build_citation(device, source_file, view, idx, extract_block_end(view, idx))
            {
                push_citation(out, "management", c.clone());
                push_citation(out, sub_key, c);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Zero-allocation ASCII case-insensitive matching helpers
// ---------------------------------------------------------------------------

#[inline]
const fn eq_ci(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

#[inline]
fn starts_with_ci(haystack: &str, prefix: &str) -> bool {
    haystack.len() >= prefix.len()
        && haystack.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

#[inline]
fn strip_prefix_ci<'a>(haystack: &'a str, prefix: &str) -> Option<&'a str> {
    if starts_with_ci(haystack, prefix) {
        Some(&haystack[prefix.len()..])
    } else {
        None
    }
}

#[inline]
fn contains_ci(haystack: &str, needle: &str) -> bool {
    let nb = needle.as_bytes();
    if nb.is_empty() {
        return true;
    }
    let hb = haystack.as_bytes();
    if hb.len() < nb.len() {
        return false;
    }
    let first = nb[0];
    let limit = hb.len() - nb.len();
    let mut i = 0;
    while i <= limit {
        if hb[i].eq_ignore_ascii_case(&first) && hb[i..i + nb.len()].eq_ignore_ascii_case(nb) {
            return true;
        }
        i += 1;
    }
    false
}

#[inline]
fn contains_kw_arg_ci(haystack: &str, keyword_with_spaces: &str, arg: &str) -> bool {
    let kb = keyword_with_spaces.as_bytes();
    let ab = arg.as_bytes();
    let total = kb.len() + ab.len();
    if total == 0 {
        return true;
    }
    let hb = haystack.as_bytes();
    if hb.len() < total {
        return false;
    }
    let first = kb[0];
    let limit = hb.len() - total;
    let mut i = 0;
    while i <= limit {
        if hb[i].eq_ignore_ascii_case(&first)
            && hb[i..i + kb.len()].eq_ignore_ascii_case(kb)
            && hb[i + kb.len()..i + total].eq_ignore_ascii_case(ab)
        {
            return true;
        }
        i += 1;
    }
    false
}

#[inline]
fn starts_with_kw_arg_ci(haystack: &str, prefix: &str, arg: &str, allow_exact: bool) -> bool {
    let Some(rest) = strip_prefix_ci(haystack, prefix) else {
        return false;
    };
    let Some(after_arg) = strip_prefix_ci(rest, arg) else {
        return false;
    };
    after_arg.starts_with(' ') || (allow_exact && after_arg.is_empty())
}

// ---------------------------------------------------------------------------
// Internal line/stanza helpers (zero-panic, zero per-line lowercase allocs)
// ---------------------------------------------------------------------------

fn build_citation(
    device: &str,
    source_file: Option<&str>,
    view: &LineView<'_>,
    start_idx: usize,
    end_idx: usize,
) -> Option<ConfigCitation> {
    if start_idx >= view.len() {
        return None;
    }
    let clamped_end = end_idx.min(view.len().saturating_sub(1)).max(start_idx);
    let capped_end = clamped_end.min(start_idx.saturating_add(MAX_STANZA_LINES - 1));
    let mut stanza = String::new();
    for idx in start_idx..=capped_end {
        if idx > start_idx {
            stanza.push('\n');
        }
        stanza.push_str(view.line(idx));
    }
    Some(ConfigCitation::new(
        device,
        source_file.map(ToOwned::to_owned),
        start_idx + 1,
        capped_end + 1,
        stanza,
    ))
}

fn leading_spaces(line: &str) -> usize {
    line.bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count()
}

/// Extracts an indent-scoped, brace-scoped, or `FortiOS` `config/edit` block starting at `start_idx`.
#[allow(clippy::cognitive_complexity)]
fn extract_block_end(view: &LineView<'_>, start_idx: usize) -> usize {
    let Some(header) = view.get(start_idx) else {
        return start_idx;
    };
    let trimmed = header.trim();

    // 1. Brace-delimited block (Junos hierarchical, VyOS, F5).
    if trimmed.ends_with('{') {
        let mut depth: i32 = 0;
        for idx in start_idx..view.len() {
            for b in view.line(idx).bytes() {
                if b == b'{' {
                    depth += 1;
                } else if b == b'}' {
                    depth -= 1;
                }
            }
            if depth <= 0 {
                return idx;
            }
        }
        return view.len().saturating_sub(1);
    }

    // 2. FortiOS `edit ... next` block.
    if starts_with_ci(trimmed, "edit ") {
        let base_indent = leading_spaces(header);
        for idx in (start_idx + 1)..view.len() {
            let line = view.line(idx);
            let t = line.trim();
            if eq_ci(t, "next") && leading_spaces(line) <= base_indent + 2 {
                return idx;
            }
            if eq_ci(t, "end") && leading_spaces(line) < base_indent {
                return idx.saturating_sub(1);
            }
        }
        return view.len().saturating_sub(1);
    }

    // 3. FortiOS `config ... end` block.
    if starts_with_ci(trimmed, "config ") {
        let mut depth: i32 = 0;
        for idx in start_idx..view.len() {
            let t = view.line(idx).trim();
            if starts_with_ci(t, "config ") {
                depth += 1;
            } else if eq_ci(t, "end") {
                depth -= 1;
                if depth <= 0 {
                    return idx;
                }
            }
        }
        return view.len().saturating_sub(1);
    }

    // 4. Flat `set ...` line (Junos/PAN-OS/VyOS).
    if starts_with_ci(trimmed, "set ") {
        return start_idx;
    }

    // 5. Standard indent-based stanza (IOS, EOS, NX-OS, IOS-XR, ASA, FRR).
    let base_indent = leading_spaces(header);
    let mut end_idx = start_idx;
    for idx in (start_idx + 1)..view.len() {
        let line = view.line(idx);
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if t == "!" {
            break;
        }
        let ind = leading_spaces(line);
        if ind <= base_indent {
            break;
        }
        end_idx = idx;
    }
    end_idx
}

fn token_equals_ci(token: &str, target: &str) -> bool {
    token
        .trim_matches(|c: char| matches!(c, '"' | '\'' | ';' | '{' | '}'))
        .eq_ignore_ascii_case(target.trim_matches(|c: char| matches!(c, '"' | '\'')))
}

fn contains_token_ci(line: &str, target: &str) -> bool {
    if target.is_empty() {
        return false;
    }
    line.split_whitespace().any(|t| token_equals_ci(t, target))
}

fn resolve_acl(view: &LineView<'_>, id: &str, detail: Option<&str>) -> Option<(usize, usize)> {
    if id.is_empty() {
        return None;
    }
    resolve_acl_named_or_junos_block(view, id, detail)
        .or_else(|| resolve_acl_junos_set(view, id, detail))
        .or_else(|| resolve_acl_flat(view, id, detail))
        .or_else(|| resolve_zone_policy(view, id, detail))
}

fn resolve_acl_named_or_junos_block(
    view: &LineView<'_>,
    id: &str,
    detail: Option<&str>,
) -> Option<(usize, usize)> {
    for &idx_u32 in &view.headers.acls {
        let idx = idx_u32 as usize;
        let trimmed = view.line(idx).trim();
        let is_named_acl_header = starts_with_ci(trimmed, "ip access-list ")
            || starts_with_ci(trimmed, "ipv6 access-list ")
            || starts_with_ci(trimmed, "ipv4 access-list ")
            || starts_with_ci(trimmed, "mac access-list ");
        if is_named_acl_header
            && trimmed
                .split_whitespace()
                .last()
                .is_some_and(|t| token_equals_ci(t, id))
        {
            let block_end = extract_block_end(view, idx);
            if let Some(det) = detail
                && let Some(sub) = narrow_acl_block(view, idx, block_end, det)
            {
                return Some(sub);
            }
            return Some((idx, block_end));
        }
    }

    for &idx_u32 in &view.headers.acls {
        let idx = idx_u32 as usize;
        let trimmed = view.line(idx).trim();
        if starts_with_ci(trimmed, "filter ") && contains_token_ci(trimmed, id) {
            let block_end = extract_block_end(view, idx);
            if let Some(det) = detail
                && let Some(sub) = narrow_junos_term(view, idx, block_end, det)
            {
                return Some(sub);
            }
            return Some((idx, block_end));
        }
    }
    None
}

fn resolve_acl_junos_set(
    view: &LineView<'_>,
    id: &str,
    detail: Option<&str>,
) -> Option<(usize, usize)> {
    let mut set_first: Option<usize> = None;
    let mut set_last: usize = 0;
    let mut term_first: Option<usize> = None;
    let mut term_last: usize = 0;
    for &idx_u32 in &view.headers.acls {
        let idx = idx_u32 as usize;
        let trimmed = view.line(idx).trim();
        if starts_with_ci(trimmed, "set firewall ") && contains_kw_arg_ci(trimmed, " filter ", id) {
            if set_first.is_none() {
                set_first = Some(idx);
            }
            set_last = idx;
            if let Some(det) = detail
                && (contains_kw_arg_ci(trimmed, " term ", det) || contains_ci(trimmed, det))
            {
                if term_first.is_none() {
                    term_first = Some(idx);
                }
                term_last = idx;
            }
        }
    }
    let first = set_first?;
    if let Some(tf) = term_first {
        return Some((tf, term_last));
    }
    Some((first, set_last))
}

fn resolve_acl_flat(view: &LineView<'_>, id: &str, detail: Option<&str>) -> Option<(usize, usize)> {
    let mut flat_matches: Vec<usize> = Vec::new();
    for &idx_u32 in &view.headers.acls {
        let idx = idx_u32 as usize;
        let mut toks = view.line(idx).split_whitespace();
        if toks
            .next()
            .is_some_and(|t| t.eq_ignore_ascii_case("access-list"))
            && toks.next().is_some_and(|t| token_equals_ci(t, id))
        {
            flat_matches.push(idx);
        }
    }
    if flat_matches.is_empty() {
        return None;
    }
    if let Some(det) = detail {
        if let Some(one_based) = parse_index_detail(det)
            && let Some(&line_idx) = flat_matches.get(one_based.saturating_sub(1))
        {
            return Some((line_idx, line_idx));
        }
        if let Some(&line_idx) = flat_matches
            .iter()
            .find(|&&i| contains_ci(view.line(i), det))
        {
            return Some((line_idx, line_idx));
        }
    }
    Some((*flat_matches.first()?, *flat_matches.last()?))
}

fn parse_index_detail(detail: &str) -> Option<usize> {
    let trimmed = detail.trim();
    for prefix in ["index ", "line ", "entry ", "#"] {
        if let Some(rest) = strip_prefix_ci(trimmed, prefix)
            && let Ok(n) = rest.trim().parse::<usize>()
            && n > 0
        {
            return Some(n);
        }
    }
    None
}

fn narrow_acl_block(
    view: &LineView<'_>,
    block_start: usize,
    block_end: usize,
    detail: &str,
) -> Option<(usize, usize)> {
    let rule_indices: Vec<usize> = ((block_start + 1)..=block_end)
        .filter(|&i| {
            let t = view.line(i).trim();
            !t.is_empty()
                && !t.starts_with('!')
                && !starts_with_ci(t, "remark ")
                && !starts_with_ci(t, "statistics ")
        })
        .collect();

    // Match explicit 1-based rule index (`index N` / `line N`).
    if let Some(one_based) = parse_index_detail(detail)
        && let Some(&line_idx) = rule_indices.get(one_based.saturating_sub(1))
    {
        return Some((line_idx, line_idx));
    }

    // Match explicit sequence number at start of line (e.g. `"10"` or `"seq 10"`).
    let trimmed_det = detail.trim();
    let seq_str = strip_prefix_ci(trimmed_det, "seq ")
        .or_else(|| strip_prefix_ci(trimmed_det, "sequence "))
        .unwrap_or(trimmed_det);
    if seq_str.bytes().all(|b| b.is_ascii_digit()) && !seq_str.is_empty() {
        for &i in &rule_indices {
            let first_tok = view.line(i).split_whitespace().next().unwrap_or("");
            if first_tok == seq_str {
                return Some((i, i));
            }
        }
    }

    // Substring match inside the block (e.g. term name or rule snippet).
    for &i in &rule_indices {
        if contains_ci(view.line(i), detail) {
            return Some((i, i));
        }
    }
    None
}

fn narrow_junos_term(
    view: &LineView<'_>,
    block_start: usize,
    block_end: usize,
    detail: &str,
) -> Option<(usize, usize)> {
    let mut term_starts = Vec::new();
    for idx in (block_start + 1)..=block_end.min(view.len().saturating_sub(1)) {
        if starts_with_ci(view.line(idx).trim(), "term ") {
            term_starts.push(idx);
        }
    }
    if let Some(one_based) = parse_index_detail(detail)
        && let Some(&t_start) = term_starts.get(one_based.saturating_sub(1))
    {
        return Some((t_start, extract_block_end(view, t_start)));
    }
    for &t_start in &term_starts {
        if contains_token_ci(view.line(t_start), detail) {
            return Some((t_start, extract_block_end(view, t_start)));
        }
    }
    None
}

fn resolve_zone_policy(
    view: &LineView<'_>,
    id: &str,
    detail: Option<&str>,
) -> Option<(usize, usize)> {
    if id.is_empty() {
        return None;
    }

    // 1. FortiOS `config firewall policy` -> `edit <id>` or `set name "<id>"`.
    if let Some(span) = resolve_fortios_edit(
        view,
        &view.headers.zone_policies,
        "config firewall policy",
        id,
        true,
    ) {
        return Some(span);
    }

    // 2. Junos hierarchical `policy <id> {`.
    for &idx_u32 in &view.headers.zone_policies {
        let idx = idx_u32 as usize;
        let trimmed = view.line(idx).trim();
        if starts_with_ci(trimmed, "policy ") && contains_token_ci(trimmed, id) {
            return Some((idx, extract_block_end(view, idx)));
        }
    }

    // 3. Junos `set security policies ... policy <id>` or PAN-OS `set rulebase security rules <id>`.
    let mut first: Option<usize> = None;
    let mut last: usize = 0;
    for &idx_u32 in &view.headers.zone_policies {
        let idx = idx_u32 as usize;
        let trimmed = view.line(idx).trim();
        if (starts_with_ci(trimmed, "set security policies ")
            && contains_kw_arg_ci(trimmed, " policy ", id))
            || (starts_with_ci(trimmed, "set rulebase security rules ")
                && contains_token_ci(trimmed, id))
        {
            if first.is_none() {
                first = Some(idx);
            }
            last = idx;
        }
    }
    if let Some(f) = first {
        return Some((f, last));
    }

    // 4. IOS `zone-pair security <id>` or `policy-map type inspect <id>`.
    for &idx_u32 in &view.headers.zone_policies {
        let idx = idx_u32 as usize;
        let trimmed = view.line(idx).trim();
        if (starts_with_ci(trimmed, "zone-pair ")
            || starts_with_ci(trimmed, "policy-map type inspect "))
            && contains_token_ci(trimmed, id)
        {
            return Some((idx, extract_block_end(view, idx)));
        }
    }

    resolve_generic(view, id, detail)
}

fn resolve_fortios_edit(
    view: &LineView<'_>,
    header_candidates: &[u32],
    config_header: &str,
    id: &str,
    match_set_name: bool,
) -> Option<(usize, usize)> {
    for &hdr_u32 in header_candidates {
        let hdr_idx = hdr_u32 as usize;
        let hdr_trimmed = view.line(hdr_idx).trim();
        let matches_header = eq_ci(hdr_trimmed, config_header)
            || strip_prefix_ci(hdr_trimmed, config_header).is_some_and(|r| r.starts_with(' '));
        if !matches_header {
            continue;
        }
        let mut section_depth: i32 = 1;
        let mut idx = hdr_idx + 1;
        while idx < view.len() {
            let trimmed = view.line(idx).trim();
            if starts_with_ci(trimmed, "config ") {
                section_depth += 1;
            } else if eq_ci(trimmed, "end") {
                section_depth -= 1;
                if section_depth <= 0 {
                    break;
                }
            } else if section_depth == 1
                && let Some(edit_target) = strip_prefix_ci(trimmed, "edit ")
            {
                let edit_end = extract_block_end(view, idx);
                if token_equals_ci(edit_target.trim(), id) {
                    return Some((idx, edit_end));
                }
                if match_set_name {
                    for sub_idx in (idx + 1)..=edit_end.min(view.len().saturating_sub(1)) {
                        let t = view.line(sub_idx).trim();
                        if let Some(rest) = strip_prefix_ci(t, "set name ")
                            && token_equals_ci(rest.trim(), id)
                        {
                            return Some((idx, edit_end));
                        }
                    }
                }
                idx = edit_end + 1;
                continue;
            }
            idx += 1;
        }
    }
    None
}

fn resolve_nat_rule(view: &LineView<'_>, id: &str, detail: Option<&str>) -> Option<(usize, usize)> {
    // 1. FortiOS VIP / IPPool / central-snat-map.
    if !id.is_empty() {
        for hdr in [
            "config firewall vip",
            "config firewall ippool",
            "config firewall central-snat-map",
        ] {
            if let Some(span) = resolve_fortios_edit(view, &view.headers.nat_rules, hdr, id, true) {
                return Some(span);
            }
        }
    }

    // 2. Junos `set security nat ...` or hierarchical `rule <id> {` / `rule-set <id> {`.
    if !id.is_empty() {
        let mut first: Option<usize> = None;
        let mut last: usize = 0;
        for &idx_u32 in &view.headers.nat_rules {
            let idx = idx_u32 as usize;
            let trimmed = view.line(idx).trim();
            if starts_with_ci(trimmed, "set security nat ") && contains_ci(trimmed, id) {
                if first.is_none() {
                    first = Some(idx);
                }
                last = idx;
            }
        }
        if let Some(f) = first {
            return Some((f, last));
        }

        for &idx_u32 in &view.headers.nat_rules {
            let idx = idx_u32 as usize;
            let trimmed = view.line(idx).trim();
            if (starts_with_ci(trimmed, "rule ") || starts_with_ci(trimmed, "rule-set "))
                && contains_token_ci(trimmed, id)
            {
                return Some((idx, extract_block_end(view, idx)));
            }
        }
    }

    // 3. IOS/EOS/NX-OS/ASA `ip nat ...` / `nat (` lines.
    let mut first_nat: Option<usize> = None;
    let mut id_match: Option<usize> = None;
    let mut det_match: Option<usize> = None;
    for &idx_u32 in &view.headers.nat_rules {
        let idx = idx_u32 as usize;
        let line = view.line(idx);
        let trimmed = line.trim();
        if starts_with_ci(trimmed, "ip nat ")
            || starts_with_ci(trimmed, "nat (")
            || starts_with_ci(trimmed, "nat ")
        {
            if first_nat.is_none() {
                first_nat = Some(idx);
            }
            if id_match.is_none() && !id.is_empty() && contains_ci(line, id) {
                id_match = Some(idx);
            }
            if det_match.is_none()
                && let Some(det) = detail
                && contains_ci(line, det)
            {
                det_match = Some(idx);
            }
        }
    }
    if let Some(i) = id_match.or(det_match).or(first_nat) {
        return Some((i, i));
    }

    resolve_generic(view, id, detail)
}

fn resolve_pbr_policy(
    view: &LineView<'_>,
    id: &str,
    detail: Option<&str>,
) -> Option<(usize, usize)> {
    if id.is_empty() {
        return None;
    }

    // 1. IOS/EOS/NX-OS `route-map <id> [permit|deny <seq>]` or IOS-XR `policy-map type pbr <id>`.
    let mut rm_matches = Vec::new();
    for &idx_u32 in &view.headers.pbr_policies {
        let idx = idx_u32 as usize;
        let trimmed = view.line(idx).trim();
        if starts_with_ci(trimmed, "route-map ")
            && trimmed
                .split_whitespace()
                .nth(1)
                .is_some_and(|t| token_equals_ci(t, id))
        {
            rm_matches.push(idx);
        } else if starts_with_ci(trimmed, "policy-map type pbr ") && contains_token_ci(trimmed, id)
        {
            return Some((idx, extract_block_end(view, idx)));
        }
    }
    if !rm_matches.is_empty() {
        if let Some(det) = detail
            && let Some(&idx) = rm_matches
                .iter()
                .find(|&&i| contains_token_ci(view.line(i), det))
        {
            return Some((idx, extract_block_end(view, idx)));
        }
        let first = rm_matches[0];
        return Some((first, extract_block_end(view, first)));
    }

    // 2. FortiOS `config router policy` -> `edit <id>`.
    if let Some(span) = resolve_fortios_edit(
        view,
        &view.headers.pbr_policies,
        "config router policy",
        id,
        false,
    ) {
        return Some(span);
    }

    // 3. Junos FBF firewall filter.
    resolve_acl(view, id, detail)
}

fn cidr_to_ios_network_mask(cidr: &str) -> Option<String> {
    let pfx: Ipv4Prefix = cidr.parse().ok()?;
    let mask = if pfx.prefix_len() == 0 {
        0u32
    } else {
        !0u32 << (32 - u32::from(pfx.prefix_len()))
    };
    let mask_ip = std::net::Ipv4Addr::from(mask);
    Some(format!("{} {mask_ip}", pfx.network()))
}

fn resolve_static_route(
    view: &LineView<'_>,
    id: &str,
    detail: Option<&str>,
) -> Option<(usize, usize)> {
    let ios_net_mask = cidr_to_ios_network_mask(id);

    // 1. IOS/EOS/NX-OS `ip route ...` / `ipv6 route ...` and Junos `set routing-options static route ...`.
    for &idx_u32 in &view.headers.static_routes {
        let idx = idx_u32 as usize;
        let trimmed = view.line(idx).trim();
        let is_static = starts_with_any_ci(
            trimmed,
            &[
                "ip route ",
                "ipv6 route ",
                "set routing-options static route ",
                "route ",
            ],
        ) || (starts_with_ci(trimmed, "set routing-instances ")
            && contains_ci(trimmed, " static route "));
        if !is_static {
            continue;
        }
        let matches_id = id.is_empty()
            || contains_ci(trimmed, id)
            || ios_net_mask
                .as_deref()
                .is_some_and(|nm| contains_ci(trimmed, nm));
        if matches_id {
            if let Some(det) = detail
                && !contains_ci(trimmed, det)
            {
                continue;
            }
            return Some((idx, extract_block_end(view, idx)));
        }
    }

    // 2. FortiOS `config router static` -> `edit ...` containing `set dst <id>` or `<net mask>`.
    for &hdr_u32 in &view.headers.static_routes {
        let hdr_idx = hdr_u32 as usize;
        let hdr_trimmed = view.line(hdr_idx).trim();
        if !eq_ci(hdr_trimmed, "config router static")
            && !eq_ci(hdr_trimmed, "config router static6")
        {
            continue;
        }
        let mut idx = hdr_idx + 1;
        while idx < view.len() {
            let trimmed = view.line(idx).trim();
            if eq_ci(trimmed, "end") {
                break;
            }
            if starts_with_ci(trimmed, "edit ") {
                let edit_end = extract_block_end(view, idx);
                let block_matches = id.is_empty()
                    || ((idx + 1)..=edit_end.min(view.len().saturating_sub(1))).any(|i| {
                        let l = view.line(i).trim();
                        contains_ci(l, id)
                            || ios_net_mask.as_deref().is_some_and(|nm| contains_ci(l, nm))
                    });
                if block_matches {
                    return Some((idx, edit_end));
                }
                idx = edit_end + 1;
                continue;
            }
            idx += 1;
        }
    }

    None
}

fn resolve_bgp_neighbor(
    view: &LineView<'_>,
    id: &str,
    detail: Option<&str>,
) -> Option<(usize, usize)> {
    // 1. FortiOS `config router bgp` -> `config neighbor` -> `edit "<id>"`.
    if !id.is_empty()
        && let Some(span) =
            resolve_fortios_edit(view, &view.headers.bgp, "config neighbor", id, false)
    {
        return Some(span);
    }

    // 2. Junos `set protocols bgp ... neighbor <id>`.
    if !id.is_empty() {
        let mut first: Option<usize> = None;
        let mut last: usize = 0;
        for &idx_u32 in &view.headers.bgp {
            let idx = idx_u32 as usize;
            let trimmed = view.line(idx).trim();
            if (starts_with_ci(trimmed, "set protocols bgp ")
                || (starts_with_ci(trimmed, "set routing-instances ")
                    && contains_ci(trimmed, " protocols bgp ")))
                && contains_kw_arg_ci(trimmed, " neighbor ", id)
            {
                if first.is_none() {
                    first = Some(idx);
                }
                last = idx;
            }
        }
        if let Some(f) = first {
            return Some((f, last));
        }
    }

    // 3. IOS/EOS/NX-OS/XR/Junos hierarchical `neighbor <id>`.
    if !id.is_empty() {
        let mut first_match: Option<usize> = None;
        let mut last_match: usize = 0;
        for &idx_u32 in &view.headers.bgp {
            let idx = idx_u32 as usize;
            let line = view.line(idx);
            let trimmed = line.trim();
            if starts_with_ci(trimmed, "neighbor ")
                && trimmed
                    .split_whitespace()
                    .nth(1)
                    .is_some_and(|t| token_equals_ci(t, id))
            {
                if trimmed.ends_with('{')
                    || view
                        .get(idx + 1)
                        .is_some_and(|next| leading_spaces(next) > leading_spaces(line))
                {
                    return Some((idx, extract_block_end(view, idx)));
                }
                if let Some(first) = first_match {
                    // Check if a top-level section header appeared between last_match and idx.
                    let separated = ((last_match + 1)..idx).any(|mid| {
                        let ml = view.line(mid);
                        leading_spaces(ml) == 0 && !ml.trim().is_empty()
                    });
                    if separated {
                        return Some((first, last_match));
                    }
                } else {
                    first_match = Some(idx);
                }
                last_match = idx;
            }
        }
        if let Some(first) = first_match {
            return Some((first, last_match));
        }
    }

    // 4. Fallback to `router bgp` header stanza.
    for &idx_u32 in &view.headers.bgp {
        let idx = idx_u32 as usize;
        let trimmed = view.line(idx).trim();
        if starts_with_ci(trimmed, "router bgp ")
            || eq_ci(trimmed, "config router bgp")
            || eq_ci(trimmed, "bgp {")
        {
            return Some((idx, extract_block_end(view, idx)));
        }
    }

    resolve_generic(view, id, detail)
}

fn resolve_bgp_policy(
    view: &LineView<'_>,
    id: &str,
    detail: Option<&str>,
) -> Option<(usize, usize)> {
    if id.is_empty() {
        return None;
    }

    // 1. IOS/EOS/NX-OS `route-map <id>`, IOS-XR `route-policy <id>`, `ip prefix-list <id>`.
    for &idx_u32 in &view.headers.bgp_policies {
        let idx = idx_u32 as usize;
        let trimmed = view.line(idx).trim();
        if starts_with_any_ci(
            trimmed,
            &[
                "route-map ",
                "route-policy ",
                "ip prefix-list ",
                "ipv6 prefix-list ",
                "policy-statement ",
            ],
        ) && contains_token_ci(trimmed, id)
        {
            return Some((idx, extract_block_end(view, idx)));
        }
    }

    // 2. Junos `set policy-options policy-statement <id>`.
    let mut first: Option<usize> = None;
    let mut last: usize = 0;
    for &idx_u32 in &view.headers.bgp_policies {
        let idx = idx_u32 as usize;
        let trimmed = view.line(idx).trim();
        if starts_with_ci(trimmed, "set policy-options ") && contains_ci(trimmed, id) {
            if first.is_none() {
                first = Some(idx);
            }
            last = idx;
        }
    }
    if let Some(f) = first {
        return Some((f, last));
    }

    // 3. FortiOS `config router route-map` -> `edit "<id>"`.
    if let Some(span) = resolve_fortios_edit(
        view,
        &view.headers.bgp_policies,
        "config router route-map",
        id,
        false,
    ) {
        return Some(span);
    }

    resolve_generic(view, id, detail)
}

fn resolve_ospf(view: &LineView<'_>, id: &str, _detail: Option<&str>) -> Option<(usize, usize)> {
    for &idx_u32 in &view.headers.ospf {
        let idx = idx_u32 as usize;
        let line = view.line(idx);
        if id.is_empty() || contains_token_ci(line, id) {
            return Some((idx, extract_block_end(view, idx)));
        }
    }
    if !id.is_empty() {
        return resolve_ospf(view, "", None);
    }
    None
}

fn resolve_isis(view: &LineView<'_>, id: &str, _detail: Option<&str>) -> Option<(usize, usize)> {
    for &idx_u32 in &view.headers.isis {
        let idx = idx_u32 as usize;
        let line = view.line(idx);
        if id.is_empty() || contains_token_ci(line, id) {
            return Some((idx, extract_block_end(view, idx)));
        }
    }
    if !id.is_empty() {
        return resolve_isis(view, "", None);
    }
    None
}

fn resolve_interface(
    view: &LineView<'_>,
    id: &str,
    _detail: Option<&str>,
) -> Option<(usize, usize)> {
    if id.is_empty() {
        return None;
    }

    // 1. FortiOS `config system interface` -> `edit "<id>"`.
    if let Some(span) = resolve_fortios_edit(
        view,
        &view.headers.interfaces,
        "config system interface",
        id,
        false,
    ) {
        return Some(span);
    }

    // 2. IOS/EOS/NX-OS/XR `interface <id>`.
    for &idx_u32 in &view.headers.interfaces {
        let idx = idx_u32 as usize;
        let trimmed = view.line(idx).trim();
        if let Some(rest) = strip_prefix_ci(trimmed, "interface ") {
            let iface_tok = rest.split_whitespace().next().unwrap_or("");
            if eq_ci(iface_tok, id) {
                return Some((idx, extract_block_end(view, idx)));
            }
        }
    }

    // 3. Junos `set interfaces <id> ...`
    let mut first: Option<usize> = None;
    let mut last: usize = 0;
    for &idx_u32 in &view.headers.interfaces {
        let idx = idx_u32 as usize;
        let trimmed = view.line(idx).trim();
        if starts_with_kw_arg_ci(trimmed, "set interfaces ", id, true) {
            if first.is_none() {
                first = Some(idx);
            }
            last = idx;
        }
    }
    if let Some(f) = first {
        return Some((f, last));
    }

    // 4. Junos hierarchical `<id> {` inside `interfaces {`.
    for &hdr_u32 in &view.headers.interfaces {
        let hdr_idx = hdr_u32 as usize;
        if eq_ci(view.line(hdr_idx).trim(), "interfaces {") {
            let block_end = extract_block_end(view, hdr_idx);
            for idx in (hdr_idx + 1)..=block_end.min(view.len().saturating_sub(1)) {
                let trimmed = view.line(idx).trim();
                if trimmed.ends_with('{') && contains_token_ci(trimmed, id) {
                    return Some((idx, extract_block_end(view, idx)));
                }
            }
        }
    }

    None
}

fn resolve_vrf(view: &LineView<'_>, id: &str, _detail: Option<&str>) -> Option<(usize, usize)> {
    if id.is_empty() {
        return None;
    }

    for &idx_u32 in &view.headers.vrfs {
        let idx = idx_u32 as usize;
        let trimmed = view.line(idx).trim();
        let is_vrf_hdr = starts_with_ci(trimmed, "vrf definition ")
            || starts_with_ci(trimmed, "ip vrf ")
            || starts_with_ci(trimmed, "vrf instance ")
            || starts_with_ci(trimmed, "vrf context ")
            || starts_with_ci(trimmed, "vrf ");
        if is_vrf_hdr && contains_token_ci(trimmed, id) {
            return Some((idx, extract_block_end(view, idx)));
        }
    }

    // Junos `set routing-instances <id> ...`
    let mut first: Option<usize> = None;
    let mut last: usize = 0;
    for &idx_u32 in &view.headers.vrfs {
        let idx = idx_u32 as usize;
        let trimmed = view.line(idx).trim();
        if starts_with_kw_arg_ci(trimmed, "set routing-instances ", id, false) {
            if first.is_none() {
                first = Some(idx);
            }
            last = idx;
        }
    }
    if let Some(f) = first {
        return Some((f, last));
    }

    // Junos hierarchical `<id> {` inside `routing-instances {`.
    for &hdr_u32 in &view.headers.vrfs {
        let hdr_idx = hdr_u32 as usize;
        if eq_ci(view.line(hdr_idx).trim(), "routing-instances {") {
            let block_end = extract_block_end(view, hdr_idx);
            for idx in (hdr_idx + 1)..=block_end.min(view.len().saturating_sub(1)) {
                let trimmed = view.line(idx).trim();
                if trimmed.ends_with('{') && contains_token_ci(trimmed, id) {
                    return Some((idx, extract_block_end(view, idx)));
                }
            }
        }
    }

    None
}

fn resolve_generic(view: &LineView<'_>, id: &str, detail: Option<&str>) -> Option<(usize, usize)> {
    if id.is_empty() {
        return None;
    }
    for idx in 0..view.len() {
        let line = view.line(idx);
        if contains_ci(line, id) && detail.is_none_or(|d| contains_ci(line, d)) {
            return Some((idx, extract_block_end(view, idx)));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_ios_acl_and_exact_line() {
        let cfg = "\
hostname r1
!
ip access-list extended EDGE_IN
 10 permit tcp 10.0.0.0 0.0.0.255 any eq 443
 20 deny ip any 192.168.100.0 0.0.0.255
 30 permit ip any any
!
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 ip access-group EDGE_IN in
!
ip route 172.16.10.0 255.255.255.0 10.0.0.2
";
        let full = resolve_stanza_in_text(
            "r1",
            Some("r1.cfg"),
            cfg,
            CitationKind::Acl,
            "EDGE_IN",
            None,
        )
        .expect("resolve full ACL");
        assert_eq!(full.line_start, 3);
        assert_eq!(full.line_end, 6);
        assert_eq!(full.format_location(), "r1.cfg:L3-L6");

        let seq20 = resolve_stanza_in_text(
            "r1",
            Some("r1.cfg"),
            cfg,
            CitationKind::Acl,
            "EDGE_IN",
            Some("20"),
        )
        .expect("resolve ACL seq 20");
        assert_eq!(seq20.line_start, 5);
        assert_eq!(seq20.line_end, 5);
        assert!(seq20.stanza.contains("20 deny ip any 192.168.100.0"));

        let idx2 = resolve_stanza_in_text(
            "r1",
            Some("r1.cfg"),
            cfg,
            CitationKind::Acl,
            "EDGE_IN",
            Some("index 2"),
        )
        .expect("resolve ACL index 2");
        assert_eq!(idx2.line_start, 5);
        assert_eq!(idx2.line_end, 5);

        let sr = resolve_stanza_in_text(
            "r1",
            Some("r1.cfg"),
            cfg,
            CitationKind::StaticRoute,
            "172.16.10.0/24",
            None,
        )
        .expect("resolve IOS dotted-mask static route from CIDR");
        assert_eq!(sr.line_start, 12);
        assert_eq!(sr.line_end, 12);
    }

    #[test]
    fn resolves_junos_hierarchical_and_set_stanzas() {
        let cfg = "\
set interfaces ge-0/0/0 unit 0 family inet address 10.1.1.1/30
set routing-options static route 10.99.0.0/24 next-hop 10.1.1.2
set firewall family inet filter EDGE_FILTER term ALLOW_HTTPS from protocol tcp
set firewall family inet filter EDGE_FILTER term ALLOW_HTTPS then accept
set firewall family inet filter EDGE_FILTER term DENY_ALL then discard
set protocols bgp group EBGP neighbor 10.1.1.2 peer-as 65002
";
        let term = resolve_stanza_in_text(
            "mx1",
            Some("mx1.set"),
            cfg,
            CitationKind::Acl,
            "EDGE_FILTER",
            Some("DENY_ALL"),
        )
        .expect("resolve Junos set term");
        assert_eq!(term.line_start, 5);
        assert_eq!(term.line_end, 5);
        assert!(term.stanza.contains("DENY_ALL"));

        let bgp = resolve_stanza_in_text(
            "mx1",
            Some("mx1.set"),
            cfg,
            CitationKind::BgpNeighbor,
            "10.1.1.2",
            None,
        )
        .expect("resolve Junos BGP neighbor");
        assert_eq!(bgp.line_start, 6);
        assert_eq!(bgp.line_end, 6);
    }

    #[test]
    fn resolves_fortios_policy_and_static_route() {
        let cfg = "\
config system interface
    edit \"port1\"
        set ip 10.0.0.1 255.255.255.0
    next
end
config firewall policy
    edit 10
        set name \"BLOCK_TELNET\"
        set srcintf \"port1\"
        set dstintf \"port2\"
        set action deny
    next
end
config router static
    edit 1
        set dst 192.168.50.0 255.255.255.0
        set gateway 10.0.0.254
    next
end
";
        let pol = resolve_stanza_in_text(
            "fw1",
            Some("fw1.conf"),
            cfg,
            CitationKind::ZonePolicy,
            "BLOCK_TELNET",
            None,
        )
        .expect("resolve FortiOS policy by name");
        assert_eq!(pol.line_start, 7);
        assert_eq!(pol.line_end, 12);
        assert!(pol.stanza.contains("set action deny"));

        let sr = resolve_stanza_in_text(
            "fw1",
            Some("fw1.conf"),
            cfg,
            CitationKind::StaticRoute,
            "192.168.50.0/24",
            None,
        )
        .expect("resolve FortiOS static route");
        assert_eq!(sr.line_start, 15);
        assert_eq!(sr.line_end, 18);
    }

    #[test]
    fn zero_panic_on_empty_or_malformed_inputs() {
        assert!(resolve_stanza_in_text("r1", None, "", CitationKind::Acl, "X", None).is_none());
        assert!(
            resolve_stanza_in_text("r1", None, "{{{{", CitationKind::Acl, "", Some("")).is_none()
        );
        assert!(
            resolve_stanza_in_text("r1", None, "   \n\n", CitationKind::Interface, "Eth1", None)
                .is_none()
        );
    }

    #[test]
    fn bgp_pair_tie_break_follows_rfc4271_10_step_precedence() {
        use hier_config_ir::BgpOrigin;
        use std::net::Ipv4Addr;

        let base = BgpRoute {
            prefix: "203.0.113.0/24".parse().expect("pfx"),
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            is_ebgp: true,
            weight: 0,
            local_preference: 100,
            as_path: vec![65002],
            confed_as_path: Vec::new(),
            origin: BgpOrigin::Igp,
            med: 0,
            communities: BTreeSet::new(),
            tag: None,
            origin_router_id: Ipv4Addr::new(2, 2, 2, 2),
            peer_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            locally_originated: false,
            aggregator: None,
            color: None,
            color2: None,
        };

        // Step 3: locally_originated beats remote before as_path_len.
        let mut local_win = base.clone();
        local_win.locally_originated = true;
        local_win.as_path = vec![65001, 65002];
        assert_eq!(
            bgp_pair_tie_break_reason(&local_win, &base),
            (3, "locally_originated")
        );

        // Step 8: igp_metric precedes origin_router_id when next_hop differs.
        let mut diff_nh_and_rid = base.clone();
        diff_nh_and_rid.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 6));
        diff_nh_and_rid.origin_router_id = Ipv4Addr::new(9, 9, 9, 9);
        assert_eq!(
            bgp_pair_tie_break_reason(&base, &diff_nh_and_rid),
            (8, "igp_metric")
        );

        // Step 9: origin_router_id when next_hop (or explicit IGP metrics) are equal.
        let mut diff_rid_only = base.clone();
        diff_rid_only.origin_router_id = Ipv4Addr::new(3, 3, 3, 3);
        assert_eq!(
            bgp_pair_tie_break_reason(&base, &diff_rid_only),
            (9, "router_id")
        );
        assert_eq!(
            bgp_pair_tie_break_reason_with_context(
                &base,
                &diff_nh_and_rid,
                Some(10),
                Some(10),
                0,
                0,
            ),
            (9, "router_id")
        );

        // Step 10: cluster_list_len precedes peer_address.
        let mut diff_peer_only = base.clone();
        diff_peer_only.peer_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
        assert_eq!(
            bgp_pair_tie_break_reason_with_context(
                &base,
                &diff_peer_only,
                Some(10),
                Some(10),
                1,
                2,
            ),
            (10, "cluster_list_len")
        );

        // Step 11: peer_address when origin_router_id, IGP metric, and cluster_list_len are equal.
        assert_eq!(
            bgp_pair_tie_break_reason(&base, &diff_peer_only),
            (11, "peer_address")
        );
    }

    fn build_dnat_vip_fixture() -> (NetworkSnapshot, Dataplane) {
        use hier_config_ir::{NeutralDeviceConfig, StaticRouteNextHop};

        let fw1_cfg = "\
hostname fw1
!
ip nat inside source static 10.10.0.10 198.51.100.10
!
interface Ethernet1
 ip address 10.0.0.1 255.255.255.252
!
ip route 198.51.100.10 255.255.255.255 10.0.0.2
ip route 10.10.0.10 255.255.255.255 10.0.0.2
ip route 10.20.0.50 255.255.255.255 10.0.0.2
";
        let r2_cfg = "\
hostname r2
!
interface Ethernet1
 ip address 10.0.0.2 255.255.255.252
!
ip route 198.51.100.10 255.255.255.255 Null0
ip route 10.10.0.10 255.255.255.255 Null0
ip route 10.20.0.50 255.255.255.255 Null0
";

        let mut m1 = crate::test_support::cfg("fw1");
        crate::test_support::add_v4_iface(&mut m1, "Ethernet1", "10.0.0.1/30");
        crate::test_support::push_static_ip(&mut m1, "198.51.100.10/32", "10.0.0.2");
        crate::test_support::push_static_ip(&mut m1, "10.10.0.10/32", "10.0.0.2");
        crate::test_support::push_static_ip(&mut m1, "10.20.0.50/32", "10.0.0.2");

        let mut m2 = crate::test_support::cfg("r2");
        crate::test_support::add_v4_iface(&mut m2, "Ethernet1", "10.0.0.2/30");
        for pfx in ["198.51.100.10/32", "10.10.0.10/32", "10.20.0.50/32"] {
            m2.routing_mut()
                .static_routes
                .push(crate::test_support::static_route(
                    pfx,
                    StaticRouteNextHop::Discard,
                ));
        }

        let snap = NetworkSnapshot::new()
            .with_device(
                "fw1",
                NeutralDeviceConfig::from_model(m1)
                    .with_raw_source(Some("fw1.cfg".to_string()), fw1_cfg),
            )
            .with_device(
                "r2",
                NeutralDeviceConfig::from_model(m2)
                    .with_raw_source(Some("r2.cfg".to_string()), r2_cfg),
            );
        let dp = Dataplane::from_snapshot(&snap);
        (snap, dp)
    }

    #[test]
    fn citations_for_trace_tracks_post_dnat_and_vip_dst_ip() {
        use hier_config_dataplane::FlowDisposition;
        use hier_config_ir::DEFAULT_VRF;
        use std::net::Ipv4Addr;

        let (snap, dp) = build_dnat_vip_fixture();
        let orig_dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let fwd_step = TraceHopStep::Routed {
            vrf: DEFAULT_VRF.to_string(),
            action: FibAction::Forward {
                egress_iface: "Ethernet1".to_string(),
                arp_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            },
        };

        // 1. Destination NAT updates active_dst_ip on the same hop and downstream hops.
        let dnat_trace = Trace {
            disposition: FlowDisposition::Accepted,
            hops: vec![
                TraceHop {
                    node: "fw1".to_string(),
                    vrf: DEFAULT_VRF.to_string(),
                    steps: vec![
                        TraceHopStep::Transformed {
                            rule_name: "198.51.100.10".to_string(),
                            direction: NatDirection::Destination,
                            original_ip: orig_dst,
                            translated_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 10)),
                        },
                        fwd_step.clone(),
                    ],
                },
                TraceHop {
                    node: "r2".to_string(),
                    vrf: DEFAULT_VRF.to_string(),
                    steps: vec![TraceHopStep::Routed {
                        vrf: DEFAULT_VRF.to_string(),
                        action: FibAction::DropNullRoute,
                    }],
                },
            ],
        };
        let dnat_cits = citations_for_trace(&snap, Some(&dp), &dnat_trace, Some(orig_dst));
        assert!(
            dnat_cits
                .iter()
                .any(|c| c.device == "fw1" && c.stanza.contains("ip route 10.10.0.10")),
            "expected fw1 post-DNAT route citation, got {dnat_cits:?}"
        );
        assert!(
            dnat_cits
                .iter()
                .any(|c| c.device == "r2" && c.stanza.contains("ip route 10.10.0.10")),
            "expected r2 post-DNAT route citation, got {dnat_cits:?}"
        );
        assert!(
            !dnat_cits
                .iter()
                .any(|c| c.stanza.contains("ip route 198.51.100.10")),
            "must not cite pre-DNAT route after DNAT: {dnat_cits:?}"
        );

        // 2. Source NAT must NOT alter active_dst_ip.
        let snat_trace = Trace {
            disposition: FlowDisposition::Accepted,
            hops: vec![TraceHop {
                node: "fw1".to_string(),
                vrf: DEFAULT_VRF.to_string(),
                steps: vec![
                    TraceHopStep::Transformed {
                        rule_name: "198.51.100.10".to_string(),
                        direction: NatDirection::Source,
                        original_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 0, 5)),
                        translated_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
                    },
                    fwd_step,
                ],
            }],
        };
        let snat_cits = citations_for_trace(&snap, Some(&dp), &snat_trace, Some(orig_dst));
        assert!(
            snat_cits
                .iter()
                .any(|c| c.device == "fw1" && c.stanza.contains("ip route 198.51.100.10")),
            "SNAT must keep original dst_ip: {snat_cits:?}"
        );
    }

    #[test]
    fn citations_for_trace_tracks_post_vip_member_ip() {
        use hier_config_dataplane::FlowDisposition;
        use hier_config_ir::DEFAULT_VRF;
        use std::net::Ipv4Addr;

        let (snap, dp) = build_dnat_vip_fixture();
        let orig_dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let vip_trace = Trace {
            disposition: FlowDisposition::Accepted,
            hops: vec![TraceHop {
                node: "fw1".to_string(),
                vrf: DEFAULT_VRF.to_string(),
                steps: vec![
                    TraceHopStep::LoadBalanced {
                        virtual_server: "VS_WEB".to_string(),
                        pool: "POOL_WEB".to_string(),
                        vip: orig_dst,
                        member_ip: IpAddr::V4(Ipv4Addr::new(10, 20, 0, 50)),
                        member_port: 443,
                        snat_ip: None,
                    },
                    TraceHopStep::Routed {
                        vrf: DEFAULT_VRF.to_string(),
                        action: FibAction::Forward {
                            egress_iface: "Ethernet1".to_string(),
                            arp_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
                        },
                    },
                ],
            }],
        };
        let vip_cits = citations_for_trace(&snap, Some(&dp), &vip_trace, Some(orig_dst));
        assert!(
            vip_cits
                .iter()
                .any(|c| c.device == "fw1" && c.stanza.contains("ip route 10.20.0.50")),
            "expected post-VIP member route citation, got {vip_cits:?}"
        );
    }

    #[test]
    fn citation_cache_sandbox_single_read_and_memoization() {
        use hier_config_core::Platform;
        use hier_config_ir::{NeutralConfig, NeutralDeviceConfig};
        use hier_config_topology::DeviceSource;

        let base =
            std::env::temp_dir().join(format!("hier_config_cit_sandbox_{}", std::process::id()));
        let allowed_root = base.join("snapshot_root");
        let outside_dir = base.join("outside");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&allowed_root).expect("create allowed root");
        std::fs::create_dir_all(&outside_dir).expect("create outside dir");

        let inside_file = allowed_root.join("r1.cfg");
        let outside_file = outside_dir.join("secret.cfg");
        std::fs::write(
            &inside_file,
            "hostname r1\nrouter bgp 65001\n neighbor 192.0.2.2 remote-as 65002\n!\n",
        )
        .expect("write inside");
        std::fs::write(&outside_file, "hostname secret\nrouter bgp 65099\n")
            .expect("write outside");

        let mut snap = NetworkSnapshot::new()
            .with_device(
                "r1",
                NeutralDeviceConfig::from_neutral(NeutralConfig::new()),
            )
            .with_device(
                "evil_abs",
                NeutralDeviceConfig::from_neutral(NeutralConfig::new()),
            )
            .with_device(
                "evil_rel",
                NeutralDeviceConfig::from_neutral(NeutralConfig::new()),
            );
        snap.set_device_source(
            "r1",
            DeviceSource::new(Platform::CiscoIos, inside_file.display().to_string()),
        );
        snap.set_device_source(
            "evil_abs",
            DeviceSource::new(Platform::CiscoIos, outside_file.display().to_string()),
        );
        snap.set_device_source(
            "evil_rel",
            DeviceSource::new(Platform::CiscoIos, "../outside/secret.cfg"),
        );

        let cache = CitationCache::with_allowed_root(&allowed_root);

        // 1. Out-of-root absolute and relative traversal paths are rejected.
        assert!(cache.index_for(&snap, "evil_abs").is_none());
        assert!(cache.index_for(&snap, "evil_rel").is_none());
        assert!(device_raw_source(&snap, "evil_rel").is_none());

        // 2. Inside-root file is read once; deleting the file proves subsequent calls use cache.
        let cit1 = cache
            .resolve(&snap, "r1", CitationKind::BgpNeighbor, "192.0.2.2", None)
            .expect("resolve r1 neighbor");
        assert_eq!(cit1.line_start, 3);
        std::fs::remove_file(&inside_file).expect("remove inside file");

        for _ in 0..1_000 {
            let cit = cache
                .resolve(&snap, "r1", CitationKind::BgpNeighbor, "192.0.2.2", None)
                .expect("memoized resolve after delete");
            assert_eq!(cit.line_start, 3);
        }
        let idx = cache.index_for(&snap, "r1").expect("cached index");
        assert_eq!(idx.memo_len(), 1);
        assert_eq!(
            idx.find_lineage_line(&["router bgp 65001", "neighbor 192.0.2.2 remote-as 65002"]),
            Some(3)
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn resolves_neutral_citations_for_ios_eos_junos_and_procurve() {
        use hier_config_ir::{
            BgpProcess, IpAccessList, ManagementConfig, NeutralDeviceConfig, NeutralVlan,
            NeutralVrf, OspfProcess, PolicyCatalog, PrefixList, RoutePolicy, SecurityConfig,
            ServiceConfig, SwitchingConfig,
        };
        use std::sync::Arc;

        // 1. Cisco IOS
        let ios_cfg = "\
hostname ios-edge-1
!
vrf definition CORP
 rd 65001:10
!
interface GigabitEthernet0/1
 ip address 10.0.1.1 255.255.255.0
!
router ospf 1
 network 10.0.1.0 0.0.0.255 area 0
!
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
!
ip route 172.16.0.0 255.255.0.0 10.0.1.2
!
ip access-list extended EDGE_IN
 10 permit tcp any any eq 443
!
ip prefix-list PFX_OUT seq 10 permit 10.0.0.0/8
route-map RM_OUT permit 10
 match ip address prefix-list PFX_OUT
!
ntp server 10.99.0.1
logging host 10.99.0.2
ip name-server 10.99.0.3
aaa new-model
snmp-server community RO_STR RO
";
        let mut ios_neutral = crate::test_support::cfg("ios-edge-1");
        ios_neutral
            .vrfs
            .insert("CORP".to_string(), NeutralVrf::default());
        crate::test_support::add_v4_iface(&mut ios_neutral, "GigabitEthernet0/1", "10.0.1.1/24");
        ios_neutral.routing_mut().bgp_processes.push(BgpProcess {
            local_as: 65001,
            ..BgpProcess::default()
        });
        ios_neutral
            .routing_mut()
            .ospf_processes
            .push(OspfProcess::default());
        crate::test_support::push_static_ip(&mut ios_neutral, "172.16.0.0/16", "10.0.1.2");
        let mut ios_sec = SecurityConfig::default();
        ios_sec
            .ipv4_acls
            .insert("EDGE_IN".to_string(), Arc::new(IpAccessList::default()));
        ios_neutral.security = Some(Arc::new(ios_sec));
        let mut ios_pol = PolicyCatalog::default();
        ios_pol
            .prefix_lists
            .insert("PFX_OUT".to_string(), Arc::new(PrefixList::default()));
        ios_pol
            .route_policies
            .insert("RM_OUT".to_string(), Arc::new(RoutePolicy::default()));
        ios_neutral.policy = Arc::new(ios_pol);
        let mut ios_mgmt = ManagementConfig::default();
        ios_mgmt.identity.domain_name = Some("corp.local".to_string());
        ios_neutral.management = Some(Arc::new(ios_mgmt));

        let ios_snap = NetworkSnapshot::new().with_device(
            "ios-edge-1",
            NeutralDeviceConfig::from_model(ios_neutral)
                .with_raw_source(Some("ios-edge-1.cfg".to_string()), ios_cfg),
        );
        let ios_cits = resolve_device_neutral_citations(&ios_snap, "ios-edge-1");
        assert_eq!(ios_cits["system"][0].line_start, 1);
        assert_eq!(
            (
                ios_cits["vrfs:CORP"][0].line_start,
                ios_cits["vrfs:CORP"][0].line_end
            ),
            (3, 4)
        );
        assert_eq!(
            (
                ios_cits["interfaces:GigabitEthernet0/1"][0].line_start,
                ios_cits["interfaces:GigabitEthernet0/1"][0].line_end
            ),
            (6, 7)
        );
        assert_eq!(
            (
                ios_cits["routing:ospf"][0].line_start,
                ios_cits["routing:ospf"][0].line_end
            ),
            (9, 10)
        );
        assert_eq!(
            (
                ios_cits["routing:bgp:65001"][0].line_start,
                ios_cits["routing:bgp:65001"][0].line_end
            ),
            (12, 13)
        );
        assert_eq!(ios_cits["routing:static"][0].line_start, 15);
        assert_eq!(
            (
                ios_cits["security:acl:EDGE_IN"][0].line_start,
                ios_cits["security:acl:EDGE_IN"][0].line_end
            ),
            (17, 18)
        );
        assert_eq!(ios_cits["policy:prefix_list:PFX_OUT"][0].line_start, 20);
        assert_eq!(
            (
                ios_cits["policy:route_map:RM_OUT"][0].line_start,
                ios_cits["policy:route_map:RM_OUT"][0].line_end
            ),
            (21, 22)
        );
        assert_eq!(ios_cits["management:ntp"][0].line_start, 24);
        assert_eq!(ios_cits["management:syslog"][0].line_start, 25);
        assert_eq!(ios_cits["management:dns"][0].line_start, 26);
        assert_eq!(ios_cits["management:aaa"][0].line_start, 27);
        assert_eq!(ios_cits["management:snmp"][0].line_start, 28);

        // 2. Arista EOS
        let eos_cfg = "\
hostname eos-leaf-1
!
vlan 100
 name SERVERS
!
mlag configuration
 domain-id LEAF_PAIR
!
interface Ethernet1
 ip address 10.10.0.1/30
!
router bgp 65100
 neighbor 10.10.0.2 remote-as 65200
";
        let mut eos_neutral = crate::test_support::cfg("eos-leaf-1");
        crate::test_support::add_v4_iface(&mut eos_neutral, "Ethernet1", "10.10.0.1/30");
        eos_neutral.routing_mut().bgp_processes.push(BgpProcess {
            local_as: 65100,
            ..BgpProcess::default()
        });
        let mut eos_sw = SwitchingConfig::default();
        eos_sw.vlans.insert(100, NeutralVlan::new(100));
        eos_neutral.switching = Some(Arc::new(eos_sw));
        let eos_snap = NetworkSnapshot::new().with_device(
            "eos-leaf-1",
            NeutralDeviceConfig::from_model(eos_neutral)
                .with_raw_source(Some("eos-leaf-1.cfg".to_string()), eos_cfg),
        );
        let eos_cits = resolve_device_neutral_citations(&eos_snap, "eos-leaf-1");
        assert_eq!(
            (
                eos_cits["switching:vlan:100"][0].line_start,
                eos_cits["switching:vlan:100"][0].line_end
            ),
            (3, 4)
        );
        assert_eq!(
            (
                eos_cits["switching:mlag"][0].line_start,
                eos_cits["switching:mlag"][0].line_end
            ),
            (6, 7)
        );
        assert_eq!(
            (
                eos_cits["interfaces:Ethernet1"][0].line_start,
                eos_cits["interfaces:Ethernet1"][0].line_end
            ),
            (9, 10)
        );
        assert_eq!(
            (
                eos_cits["routing:bgp:65100"][0].line_start,
                eos_cits["routing:bgp:65100"][0].line_end
            ),
            (12, 13)
        );

        // 3. Juniper Junos (`set` format)
        let junos_cfg = "\
set system host-name mx-core-1
set interfaces ge-0/0/0 unit 0 family inet address 10.2.2.1/30
set routing-instances PROD instance-type vrf
set protocols bgp group EBGP neighbor 10.2.2.2 peer-as 65099
set firewall family inet filter EDGE_FILTER term ALLOW then accept
set system ntp server 10.99.0.1
set snmp community public authorization read-only
";
        let mut junos_neutral = crate::test_support::cfg("mx-core-1");
        crate::test_support::add_v4_iface(&mut junos_neutral, "ge-0/0/0.0", "10.2.2.1/30");
        junos_neutral
            .vrfs
            .insert("PROD".to_string(), NeutralVrf::default());
        junos_neutral.routing_mut().bgp_processes.push(BgpProcess {
            local_as: 65001,
            ..BgpProcess::default()
        });
        let mut junos_sec = SecurityConfig::default();
        junos_sec
            .ipv4_acls
            .insert("EDGE_FILTER".to_string(), Arc::new(IpAccessList::default()));
        junos_neutral.security = Some(Arc::new(junos_sec));
        let mut junos_mgmt = ManagementConfig::default();
        junos_mgmt.identity.timezone = Some("UTC".to_string());
        junos_neutral.management = Some(Arc::new(junos_mgmt));
        let junos_snap = NetworkSnapshot::new().with_device(
            "mx-core-1",
            NeutralDeviceConfig::from_model(junos_neutral)
                .with_raw_source(Some("mx-core-1.set".to_string()), junos_cfg),
        );
        let junos_cits = resolve_device_neutral_citations(&junos_snap, "mx-core-1");
        assert_eq!(junos_cits["system"][0].line_start, 1);
        assert_eq!(junos_cits["interfaces:ge-0/0/0.0"][0].line_start, 2);
        assert_eq!(junos_cits["vrfs:PROD"][0].line_start, 3);
        assert_eq!(junos_cits["routing:bgp:65001"][0].line_start, 4);
        assert_eq!(junos_cits["security:acl:EDGE_FILTER"][0].line_start, 5);
        assert_eq!(junos_cits["management:ntp"][0].line_start, 6);
        assert_eq!(junos_cits["management:snmp"][0].line_start, 7);

        // 4. HP ProCurve
        let procurve_cfg = "\
hostname \"hp-access-1\"
sntp server 10.99.0.10
aaa port-access authenticator active
vlan 10
   name \"USERS\"
   ip address 10.30.10.1 255.255.255.0
   exit
interface 1
   name \"UPLINK\"
   exit
snmp-server community \"public\" unrestricted
";
        let mut hp_neutral = crate::test_support::cfg("hp-access-1");
        crate::test_support::add_v4_iface(&mut hp_neutral, "1", "10.30.10.1/24");
        crate::test_support::add_v4_iface(&mut hp_neutral, "Vlan10", "10.30.10.1/24");
        let mut hp_sw = SwitchingConfig::default();
        hp_sw.vlans.insert(10, NeutralVlan::new(10));
        hp_neutral.switching = Some(Arc::new(hp_sw));
        let hp_svc = ServiceConfig {
            nac_global_enabled: true,
            ..ServiceConfig::default()
        };
        hp_neutral.services = Some(Arc::new(hp_svc));
        let mut hp_mgmt = ManagementConfig::default();
        hp_mgmt.identity.timezone = Some("UTC".to_string());
        hp_neutral.management = Some(Arc::new(hp_mgmt));
        let hp_snap = NetworkSnapshot::new().with_device(
            "hp-access-1",
            NeutralDeviceConfig::from_model(hp_neutral)
                .with_raw_source(Some("hp-access-1.cfg".to_string()), procurve_cfg),
        );
        let hp_cits = resolve_device_neutral_citations(&hp_snap, "hp-access-1");
        assert_eq!(hp_cits["system"][0].line_start, 1);
        assert_eq!(hp_cits["management:ntp"][0].line_start, 2);
        assert_eq!(hp_cits["management:nac"][0].line_start, 3);
        assert_eq!(
            (
                hp_cits["interfaces:Vlan10"][0].line_start,
                hp_cits["interfaces:Vlan10"][0].line_end
            ),
            (4, 7)
        );
        assert_eq!(
            (
                hp_cits["interfaces:1"][0].line_start,
                hp_cits["interfaces:1"][0].line_end
            ),
            (8, 10)
        );
        assert_eq!(hp_cits["management:snmp"][0].line_start, 11);

        // 5. Missing raw config / unknown device returns empty map gracefully.
        let empty_snap = NetworkSnapshot::new().with_device(
            "synth",
            NeutralDeviceConfig::from_neutral(NeutralConfig::new()),
        );
        assert!(resolve_device_neutral_citations(&empty_snap, "synth").is_empty());
        assert!(resolve_device_neutral_citations(&empty_snap, "missing").is_empty());
    }
}
