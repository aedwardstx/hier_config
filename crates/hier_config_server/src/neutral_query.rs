//! Compiled zero-full-DOM `neutral_query` engine (`NeutralPathPlan`).
//!
//! Replaces per-device `serde_json::to_value(&dev.neutral)` reflection with:
//! 1. **`TopLevelDomainJump` (`O(1)`):** dispatches directly to the target top-level
//!    [`NeutralConfig`](hier_config_ir::NeutralConfig) domain field, honoring exact
//!    `skip_serializing_if` emptiness predicates while skipping the other 12 domains.
//! 2. **`KeyedMapJump` (`O(log K)`):** jumps straight to literal `BTreeMap` /
//!    `CatalogMap` keys without walking sibling entries.
//! 3. **`PathProjector` (`serde::Serializer`):** streams only matching subtrees in
//!    `O(path_depth)` with zero `serde_json::Value` allocation for non-matching branches
//!    or scalar leaves, while redacting `SecretValue` and secret-keyed paths and
//!    preserving 100% bit-for-bit equivalence with `serde_json::to_value` reflection.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use hier_config_ir::{NeutralConfig, NeutralDeviceConfig, StructureGraph};
use hier_config_questions_core::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable};
use serde::Serialize;
use serde::ser::{
    self, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant, SerializeTuple,
    SerializeTupleStruct, SerializeTupleVariant,
};
use serde_json::Value;

use crate::error::ServerError;

/// Safety cap on non-distinct `neutral_query` rows returned from a single query.
pub const MAX_NEUTRAL_QUERY_ROWS: usize = 100_000;

/// Number of sample device names rendered in `SampleNodes` for `distinct=true` queries.
pub const NEUTRAL_QUERY_SAMPLE_NODES_LIMIT: usize = 5;

/// Parsed segment of a `neutral_query` path expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathSegment {
    /// Literal object/struct/map key (`interfaces`, `Ethernet1`, `mtu`).
    Key(String),
    /// Wildcard (`*` or `[*]`) matching every key of an object/map or element of an array.
    Wildcard,
    /// Numeric array index (`[0]`, `[2]`).
    Index(usize),
}

/// Parses a `neutral_query` path expression into [`PathSegment`]s.
///
/// # Errors
///
/// Returns [`ServerError::BadRequest`] if the path is empty or syntactically invalid.
pub fn parse_neutral_path(raw: &str) -> Result<Vec<PathSegment>, ServerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ServerError::BadRequest(
            "neutral_query requires a non-empty 'path' parameter (e.g. 'management.time_and_naming.ntp_servers[*].address')".to_string(),
        ));
    }

    let mut segments = Vec::new();
    for part in trimmed.split('.') {
        if part.is_empty() {
            return Err(ServerError::BadRequest(format!(
                "invalid neutral_query path '{trimmed}': empty segment"
            )));
        }
        if part == "*" {
            segments.push(PathSegment::Wildcard);
            continue;
        }
        let mut rest = part;
        if let Some(bracket_pos) = rest.find('[') {
            let prefix = &rest[..bracket_pos];
            if !prefix.is_empty() {
                if prefix == "*" {
                    segments.push(PathSegment::Wildcard);
                } else {
                    segments.push(PathSegment::Key(prefix.to_string()));
                }
            }
            rest = &rest[bracket_pos..];
            while !rest.is_empty() {
                let Some(after_open) = rest.strip_prefix('[') else {
                    return Err(ServerError::BadRequest(format!(
                        "invalid neutral_query path '{trimmed}': unexpected token '{rest}'"
                    )));
                };
                let Some(close_pos) = after_open.find(']') else {
                    return Err(ServerError::BadRequest(format!(
                        "invalid neutral_query path '{trimmed}': unclosed '['"
                    )));
                };
                let inner = after_open[..close_pos].trim();
                if inner == "*" {
                    segments.push(PathSegment::Wildcard);
                } else {
                    let idx = inner.parse::<usize>().map_err(|_| {
                        ServerError::BadRequest(format!(
                            "invalid neutral_query path '{trimmed}': expected '*' or non-negative integer inside '[...]', got '{inner}'"
                        ))
                    })?;
                    segments.push(PathSegment::Index(idx));
                }
                rest = &after_open[close_pos + 1..];
            }
        } else {
            segments.push(PathSegment::Key(part.to_string()));
        }
    }

    if segments.is_empty() {
        return Err(ServerError::BadRequest(
            "neutral_query requires a non-empty 'path' parameter".to_string(),
        ));
    }
    Ok(segments)
}

/// Returns `true` when `key` identifies a credential/secret field whose leaf value
/// must be redacted to `"<REDACTED>"`.
#[must_use]
pub fn is_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "secrets"
            | "secret"
            | "password"
            | "psk"
            | "passphrase"
            | "private_key"
            | "pre_shared_key"
            | "community"
            | "snmp_community"
            | "auth_key"
            | "key_string"
            | "md5"
            | "hash"
            | "token"
            | "encrypted"
    ) || lower.ends_with("_secret")
        || lower.ends_with("_password")
        || lower.ends_with("_psk")
        || lower.ends_with("_passphrase")
        || lower.ends_with("_community")
        || lower.ends_with("_auth_key")
        || lower.ends_with("_key_string")
        || lower.ends_with("_md5")
        || lower.ends_with("_hash")
        || lower.ends_with("_token")
        || lower.ends_with("_encrypted")
}

/// Compiled `value_filter` predicate (regex if valid, otherwise case-insensitive substring).
#[derive(Debug, Clone)]
pub enum ValueFilter {
    /// Compiled regex pattern (cached via `hier_config_core::regex_cache`).
    Regex(String),
    /// Lowercased substring needle.
    Substring(String),
}

impl ValueFilter {
    /// Compiles an optional raw filter string.
    #[must_use]
    pub fn compile(raw: Option<&str>) -> Option<Self> {
        let trimmed = raw?.trim();
        if trimmed.is_empty() {
            return None;
        }
        if hier_config_core::regex_cache::regex(trimmed).is_some() {
            Some(Self::Regex(trimmed.to_string()))
        } else {
            Some(Self::Substring(trimmed.to_ascii_lowercase()))
        }
    }

    /// Returns `true` if `candidate` matches this filter.
    #[must_use]
    pub fn matches(&self, candidate: &str) -> bool {
        match self {
            Self::Regex(pat) => {
                hier_config_core::regex_cache::regex(pat).is_some_and(|re| re.is_match(candidate))
            }
            Self::Substring(needle) => candidate.to_ascii_lowercase().contains(needle),
        }
    }
}

/// Streaming aggregator for `neutral_query` with `distinct=true`.
#[derive(Debug, Default)]
pub struct NeutralDistinctAccumulator {
    grouped: BTreeMap<String, (BTreeSet<String>, u64)>,
}

impl NeutralDistinctAccumulator {
    /// Records one matched `(node, rendered_value)` pair.
    pub fn push(&mut self, node: &str, value: String) {
        let entry = self.grouped.entry(value).or_default();
        if !entry.0.contains(node) {
            entry.0.insert(node.to_string());
        }
        entry.1 += 1;
    }

    /// Finalizes the accumulated counts into a ranked `neutral_query` [`AnswerTable`].
    #[must_use]
    pub fn into_table(self) -> AnswerTable {
        let mut ranked: Vec<(String, BTreeSet<String>, u64)> = self
            .grouped
            .into_iter()
            .map(|(val, (devs, count))| (val, devs, count))
            .collect();
        ranked.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));

        let columns = vec![
            AnswerColumn::new("Value", AnswerColumnType::String),
            AnswerColumn::new("DeviceCount", AnswerColumnType::Integer),
            AnswerColumn::new("MatchCount", AnswerColumnType::Integer),
            AnswerColumn::new("SampleNodes", AnswerColumnType::String),
        ];
        let mut table = AnswerTable::new("neutral_query", columns);
        for (val, devs, match_count) in ranked {
            let dev_count = devs.len();
            let mut sample_str = String::new();
            for (i, dev) in devs
                .iter()
                .take(NEUTRAL_QUERY_SAMPLE_NODES_LIMIT)
                .enumerate()
            {
                if i > 0 {
                    sample_str.push_str(", ");
                }
                sample_str.push_str(dev);
            }
            if dev_count > NEUTRAL_QUERY_SAMPLE_NODES_LIMIT {
                let _ = write!(
                    sample_str,
                    " (+{} more)",
                    dev_count - NEUTRAL_QUERY_SAMPLE_NODES_LIMIT
                );
            }
            table.push_row(
                AnswerRow::new()
                    .with_value("Value", val)
                    .with_value("DeviceCount", dev_count as u64)
                    .with_value("MatchCount", match_count)
                    .with_value("SampleNodes", sample_str),
            );
        }
        table
    }
}

// ---------------------------------------------------------------------------
// Compiled NeutralPathPlan (TopLevelDomainJump + KeyedMapJump)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RoutingSubmap {
    BfdProfiles,
    TrackObjects,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicySubmap {
    PrefixLists,
    CommunityLists,
    AsPathLists,
    RoutePolicies,
    RouteConditions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecuritySubmap {
    Ipv4Acls,
    Ipv6Acls,
    L2Acls,
    NetworkObjectGroups,
    ServiceObjectGroups,
    NatPools,
    SecurityZones,
    ApplicationGroups,
    WebfilterProfiles,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OverlaysSubmap {
    VxlanVnis,
    PbrPolicies,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServicesSubmap {
    LbPools,
    VirtualServers,
    QosClassMaps,
    QosPolicyMaps,
    NacUserRoles,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TopLevelDomainJump {
    System,
    Vrfs {
        keyed: Option<String>,
    },
    Interfaces {
        keyed: Option<String>,
    },
    Routing {
        keyed: Option<(RoutingSubmap, String)>,
    },
    Policy {
        keyed: Option<(PolicySubmap, String)>,
    },
    Switching {
        vlan_key: Option<String>,
    },
    Security {
        keyed: Option<(SecuritySubmap, String)>,
    },
    Overlays {
        keyed: Option<(OverlaysSubmap, String)>,
    },
    Services {
        keyed: Option<(ServicesSubmap, String)>,
    },
    Management,
    Custom {
        keyed: Option<String>,
    },
    Secrets {
        keyed: Option<String>,
    },
    DormantStructures,
    WildcardRoot,
    NeverMatches,
}

/// Pre-compiled execution plan for a `neutral_query` path expression.
///
/// Compiled once per query and executed across all matched devices without
/// serializing the full [`NeutralConfig`] to a `serde_json::Value` DOM.
#[derive(Debug, Clone)]
pub struct NeutralPathPlan {
    segments: Vec<PathSegment>,
    jump: TopLevelDomainJump,
}

impl NeutralPathPlan {
    /// Parses and compiles `raw_path` into a [`NeutralPathPlan`].
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::BadRequest`] if `raw_path` is empty or syntactically invalid.
    pub fn compile(raw_path: &str) -> Result<Self, ServerError> {
        let segments = parse_neutral_path(raw_path)?;
        let jump = compile_jump(&segments);
        Ok(Self { segments, jump })
    }

    /// Returns the parsed [`PathSegment`]s.
    #[must_use]
    pub fn segments(&self) -> &[PathSegment] {
        &self.segments
    }

    /// Evaluates this compiled path plan against a [`NeutralDeviceConfig`],
    /// appending `(resolved_path, rendered_value)` pairs into `out`.
    ///
    /// Synthesizes `dormant_structures` on demand from [`StructureGraph`] when
    /// targeting `dormant_structures` on a full-hydration device where
    /// `dev.neutral.dormant_structures` is absent or empty.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Internal`] if serde projection fails.
    pub fn evaluate_device(
        &self,
        dev: &NeutralDeviceConfig,
        out: &mut Vec<(String, String)>,
    ) -> Result<(), ServerError> {
        if matches!(self.jump, TopLevelDomainJump::DormantStructures) {
            return self.evaluate_dormant_structures(dev, out);
        }
        self.evaluate_neutral(&dev.neutral, out)
    }

    /// Evaluates this compiled path plan directly against a [`NeutralConfig`],
    /// appending `(resolved_path, rendered_value)` pairs into `out`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Internal`] if serde projection fails.
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    pub fn evaluate_neutral(
        &self,
        neutral: &NeutralConfig,
        out: &mut Vec<(String, String)>,
    ) -> Result<(), ServerError> {
        let mut path_buf = String::with_capacity(64);
        match &self.jump {
            TopLevelDomainJump::NeverMatches => Ok(()),
            TopLevelDomainJump::WildcardRoot => {
                project_value(neutral, &self.segments, &mut path_buf, false, out)
            }
            TopLevelDomainJump::System => {
                if neutral.system.is_empty() {
                    return Ok(());
                }
                path_buf.push_str("system");
                project_value(
                    &neutral.system,
                    &self.segments[1..],
                    &mut path_buf,
                    false,
                    out,
                )
            }
            TopLevelDomainJump::Vrfs { keyed } => {
                if neutral.vrfs.is_empty() {
                    return Ok(());
                }
                if let Some(key) = keyed {
                    let Some(vrf) = neutral.vrfs.get(key) else {
                        return Ok(());
                    };
                    path_buf.push_str("vrfs.");
                    path_buf.push_str(key);
                    project_value(
                        vrf,
                        &self.segments[2..],
                        &mut path_buf,
                        is_secret_key(key),
                        out,
                    )
                } else {
                    path_buf.push_str("vrfs");
                    project_value(
                        &neutral.vrfs,
                        &self.segments[1..],
                        &mut path_buf,
                        false,
                        out,
                    )
                }
            }
            TopLevelDomainJump::Interfaces { keyed } => {
                if neutral.interfaces.is_empty() {
                    return Ok(());
                }
                if let Some(key) = keyed {
                    let Some(iface) = neutral.interfaces.get(key) else {
                        return Ok(());
                    };
                    path_buf.push_str("interfaces.");
                    path_buf.push_str(key);
                    project_value(
                        iface,
                        &self.segments[2..],
                        &mut path_buf,
                        is_secret_key(key),
                        out,
                    )
                } else {
                    path_buf.push_str("interfaces");
                    project_value(
                        &neutral.interfaces,
                        &self.segments[1..],
                        &mut path_buf,
                        false,
                        out,
                    )
                }
            }
            TopLevelDomainJump::Routing { keyed } => {
                if neutral.routing.is_empty() {
                    return Ok(());
                }
                if let Some((submap, key)) = keyed {
                    return self.project_routing_keyed(
                        &neutral.routing,
                        *submap,
                        key,
                        &mut path_buf,
                        out,
                    );
                }
                path_buf.push_str("routing");
                project_value(
                    neutral.routing.as_ref(),
                    &self.segments[1..],
                    &mut path_buf,
                    false,
                    out,
                )
            }
            TopLevelDomainJump::Policy { keyed } => {
                if neutral.policy.is_empty() {
                    return Ok(());
                }
                if let Some((submap, key)) = keyed {
                    return self.project_policy_keyed(
                        &neutral.policy,
                        *submap,
                        key,
                        &mut path_buf,
                        out,
                    );
                }
                path_buf.push_str("policy");
                project_value(
                    neutral.policy.as_ref(),
                    &self.segments[1..],
                    &mut path_buf,
                    false,
                    out,
                )
            }
            TopLevelDomainJump::Switching { vlan_key } => {
                let Some(sw) = neutral.switching.as_deref() else {
                    return Ok(());
                };
                if let Some(key) = vlan_key {
                    let Some(vlan_id) = parse_canonical_u16(key) else {
                        return Ok(());
                    };
                    let Some(vlan) = sw.vlans.get(&vlan_id) else {
                        return Ok(());
                    };
                    path_buf.push_str("switching.vlans.");
                    path_buf.push_str(key);
                    return project_value(
                        vlan,
                        &self.segments[3..],
                        &mut path_buf,
                        is_secret_key(key),
                        out,
                    );
                }
                path_buf.push_str("switching");
                project_value(sw, &self.segments[1..], &mut path_buf, false, out)
            }
            TopLevelDomainJump::Security { keyed } => {
                let Some(sec) = neutral.security.as_deref() else {
                    return Ok(());
                };
                if let Some((submap, key)) = keyed {
                    return self.project_security_keyed(sec, *submap, key, &mut path_buf, out);
                }
                path_buf.push_str("security");
                project_value(sec, &self.segments[1..], &mut path_buf, false, out)
            }
            TopLevelDomainJump::Overlays { keyed } => {
                let Some(ov) = neutral.overlays.as_deref() else {
                    return Ok(());
                };
                if let Some((submap, key)) = keyed {
                    return self.project_overlays_keyed(ov, *submap, key, &mut path_buf, out);
                }
                path_buf.push_str("overlays");
                project_value(ov, &self.segments[1..], &mut path_buf, false, out)
            }
            TopLevelDomainJump::Services { keyed } => {
                let Some(svc) = neutral.services.as_deref() else {
                    return Ok(());
                };
                if let Some((submap, key)) = keyed {
                    return self.project_services_keyed(svc, *submap, key, &mut path_buf, out);
                }
                path_buf.push_str("services");
                project_value(svc, &self.segments[1..], &mut path_buf, false, out)
            }
            TopLevelDomainJump::Management => {
                let Some(mgmt) = neutral.management.as_deref() else {
                    return Ok(());
                };
                path_buf.push_str("management");
                project_value(mgmt, &self.segments[1..], &mut path_buf, false, out)
            }
            TopLevelDomainJump::Custom { keyed } => {
                let Some(custom) = neutral.custom.as_deref() else {
                    return Ok(());
                };
                if let Some(key) = keyed {
                    let Some(val) = custom.get(key) else {
                        return Ok(());
                    };
                    path_buf.push_str("custom.");
                    path_buf.push_str(key);
                    project_value(
                        val,
                        &self.segments[2..],
                        &mut path_buf,
                        is_secret_key(key),
                        out,
                    )
                } else {
                    path_buf.push_str("custom");
                    project_value(custom, &self.segments[1..], &mut path_buf, false, out)
                }
            }
            TopLevelDomainJump::Secrets { keyed } => {
                let Some(secrets) = neutral.secrets.as_deref() else {
                    return Ok(());
                };
                if let Some(key) = keyed {
                    let Some(val) = secrets.get(key) else {
                        return Ok(());
                    };
                    path_buf.push_str("secrets.");
                    path_buf.push_str(key);
                    project_value(val, &self.segments[2..], &mut path_buf, true, out)
                } else {
                    path_buf.push_str("secrets");
                    project_value(secrets, &self.segments[1..], &mut path_buf, true, out)
                }
            }
            TopLevelDomainJump::DormantStructures => {
                let Some(dormant) = neutral.dormant_structures.as_deref() else {
                    return Ok(());
                };
                path_buf.push_str("dormant_structures");
                project_value(dormant, &self.segments[1..], &mut path_buf, false, out)
            }
        }
    }

    fn evaluate_dormant_structures(
        &self,
        dev: &NeutralDeviceConfig,
        out: &mut Vec<(String, String)>,
    ) -> Result<(), ServerError> {
        let mut path_buf = String::with_capacity(64);
        path_buf.push_str("dormant_structures");
        if let Some(dormant) = dev.neutral.dormant_structures.as_deref()
            && !dormant.is_empty()
        {
            return project_value(dormant, &self.segments[1..], &mut path_buf, false, out);
        }
        let graph = StructureGraph::from_device(dev);
        let unused = graph.unused_structures(dev.neutral.dormant_structures.as_deref());
        if unused.is_empty() {
            return Ok(());
        }
        project_value(&unused, &self.segments[1..], &mut path_buf, false, out)
    }

    fn project_routing_keyed(
        &self,
        routing: &hier_config_ir::RoutingConfig,
        submap: RoutingSubmap,
        key: &str,
        path_buf: &mut String,
        out: &mut Vec<(String, String)>,
    ) -> Result<(), ServerError> {
        match submap {
            RoutingSubmap::BfdProfiles => {
                let Some(v) = routing.bfd_profiles.get(key) else {
                    return Ok(());
                };
                path_buf.push_str("routing.bfd_profiles.");
                path_buf.push_str(key);
                project_value(v, &self.segments[3..], path_buf, is_secret_key(key), out)
            }
            RoutingSubmap::TrackObjects => {
                let Some(id) = parse_canonical_u32(key) else {
                    return Ok(());
                };
                let Some(v) = routing.track_objects.get(&id) else {
                    return Ok(());
                };
                path_buf.push_str("routing.track_objects.");
                path_buf.push_str(key);
                project_value(v, &self.segments[3..], path_buf, is_secret_key(key), out)
            }
        }
    }

    fn project_policy_keyed(
        &self,
        policy: &hier_config_ir::PolicyCatalog,
        submap: PolicySubmap,
        key: &str,
        path_buf: &mut String,
        out: &mut Vec<(String, String)>,
    ) -> Result<(), ServerError> {
        let prefix = match submap {
            PolicySubmap::PrefixLists => "policy.prefix_lists.",
            PolicySubmap::CommunityLists => "policy.community_lists.",
            PolicySubmap::AsPathLists => "policy.as_path_lists.",
            PolicySubmap::RoutePolicies => "policy.route_policies.",
            PolicySubmap::RouteConditions => "policy.route_conditions.",
        };
        let redacted = is_secret_key(key);
        match submap {
            PolicySubmap::PrefixLists => {
                let Some(v) = policy.prefix_lists.get(key) else {
                    return Ok(());
                };
                path_buf.push_str(prefix);
                path_buf.push_str(key);
                project_value(v, &self.segments[3..], path_buf, redacted, out)
            }
            PolicySubmap::CommunityLists => {
                let Some(v) = policy.community_lists.get(key) else {
                    return Ok(());
                };
                path_buf.push_str(prefix);
                path_buf.push_str(key);
                project_value(v, &self.segments[3..], path_buf, redacted, out)
            }
            PolicySubmap::AsPathLists => {
                let Some(v) = policy.as_path_lists.get(key) else {
                    return Ok(());
                };
                path_buf.push_str(prefix);
                path_buf.push_str(key);
                project_value(v, &self.segments[3..], path_buf, redacted, out)
            }
            PolicySubmap::RoutePolicies => {
                let Some(v) = policy.route_policies.get(key) else {
                    return Ok(());
                };
                path_buf.push_str(prefix);
                path_buf.push_str(key);
                project_value(v, &self.segments[3..], path_buf, redacted, out)
            }
            PolicySubmap::RouteConditions => {
                let Some(v) = policy.route_conditions.get(key) else {
                    return Ok(());
                };
                path_buf.push_str(prefix);
                path_buf.push_str(key);
                project_value(v, &self.segments[3..], path_buf, redacted, out)
            }
        }
    }

    fn project_security_keyed(
        &self,
        sec: &hier_config_ir::SecurityConfig,
        submap: SecuritySubmap,
        key: &str,
        path_buf: &mut String,
        out: &mut Vec<(String, String)>,
    ) -> Result<(), ServerError> {
        let redacted = is_secret_key(key);
        match submap {
            SecuritySubmap::Ipv4Acls => {
                let Some(v) = sec.ipv4_acls.get(key) else {
                    return Ok(());
                };
                path_buf.push_str("security.ipv4_acls.");
                path_buf.push_str(key);
                project_value(v, &self.segments[3..], path_buf, redacted, out)
            }
            SecuritySubmap::Ipv6Acls => {
                let Some(v) = sec.ipv6_acls.get(key) else {
                    return Ok(());
                };
                path_buf.push_str("security.ipv6_acls.");
                path_buf.push_str(key);
                project_value(v, &self.segments[3..], path_buf, redacted, out)
            }
            SecuritySubmap::L2Acls => {
                let Some(v) = sec.l2_acls.get(key) else {
                    return Ok(());
                };
                path_buf.push_str("security.l2_acls.");
                path_buf.push_str(key);
                project_value(v, &self.segments[3..], path_buf, redacted, out)
            }
            SecuritySubmap::NetworkObjectGroups => {
                let Some(v) = sec.network_object_groups.get(key) else {
                    return Ok(());
                };
                path_buf.push_str("security.network_object_groups.");
                path_buf.push_str(key);
                project_value(v.as_ref(), &self.segments[3..], path_buf, redacted, out)
            }
            SecuritySubmap::ServiceObjectGroups => {
                let Some(v) = sec.service_object_groups.get(key) else {
                    return Ok(());
                };
                path_buf.push_str("security.service_object_groups.");
                path_buf.push_str(key);
                project_value(v.as_ref(), &self.segments[3..], path_buf, redacted, out)
            }
            SecuritySubmap::NatPools => {
                let Some(v) = sec.nat_pools.get(key) else {
                    return Ok(());
                };
                path_buf.push_str("security.nat_pools.");
                path_buf.push_str(key);
                project_value(v, &self.segments[3..], path_buf, redacted, out)
            }
            SecuritySubmap::SecurityZones => {
                let Some(v) = sec.security_zones.get(key) else {
                    return Ok(());
                };
                path_buf.push_str("security.security_zones.");
                path_buf.push_str(key);
                project_value(v, &self.segments[3..], path_buf, redacted, out)
            }
            SecuritySubmap::ApplicationGroups => {
                let Some(v) = sec.application_groups.get(key) else {
                    return Ok(());
                };
                path_buf.push_str("security.application_groups.");
                path_buf.push_str(key);
                project_value(v, &self.segments[3..], path_buf, redacted, out)
            }
            SecuritySubmap::WebfilterProfiles => {
                let Some(v) = sec.webfilter_profiles.get(key) else {
                    return Ok(());
                };
                path_buf.push_str("security.webfilter_profiles.");
                path_buf.push_str(key);
                project_value(v, &self.segments[3..], path_buf, redacted, out)
            }
        }
    }

    fn project_overlays_keyed(
        &self,
        ov: &hier_config_ir::OverlayTeConfig,
        submap: OverlaysSubmap,
        key: &str,
        path_buf: &mut String,
        out: &mut Vec<(String, String)>,
    ) -> Result<(), ServerError> {
        let redacted = is_secret_key(key);
        match submap {
            OverlaysSubmap::VxlanVnis => {
                let Some(id) = parse_canonical_u32(key) else {
                    return Ok(());
                };
                let Some(v) = ov.vxlan_vnis.get(&id) else {
                    return Ok(());
                };
                path_buf.push_str("overlays.vxlan_vnis.");
                path_buf.push_str(key);
                project_value(v, &self.segments[3..], path_buf, redacted, out)
            }
            OverlaysSubmap::PbrPolicies => {
                let Some(v) = ov.pbr_policies.get(key) else {
                    return Ok(());
                };
                path_buf.push_str("overlays.pbr_policies.");
                path_buf.push_str(key);
                project_value(v, &self.segments[3..], path_buf, redacted, out)
            }
        }
    }

    fn project_services_keyed(
        &self,
        svc: &hier_config_ir::ServiceConfig,
        submap: ServicesSubmap,
        key: &str,
        path_buf: &mut String,
        out: &mut Vec<(String, String)>,
    ) -> Result<(), ServerError> {
        let redacted = is_secret_key(key);
        match submap {
            ServicesSubmap::LbPools => {
                let Some(v) = svc.lb_pools.get(key) else {
                    return Ok(());
                };
                path_buf.push_str("services.lb_pools.");
                path_buf.push_str(key);
                project_value(v, &self.segments[3..], path_buf, redacted, out)
            }
            ServicesSubmap::VirtualServers => {
                let Some(v) = svc.virtual_servers.get(key) else {
                    return Ok(());
                };
                path_buf.push_str("services.virtual_servers.");
                path_buf.push_str(key);
                project_value(v, &self.segments[3..], path_buf, redacted, out)
            }
            ServicesSubmap::QosClassMaps => {
                let Some(v) = svc.qos_class_maps.get(key) else {
                    return Ok(());
                };
                path_buf.push_str("services.qos_class_maps.");
                path_buf.push_str(key);
                project_value(v, &self.segments[3..], path_buf, redacted, out)
            }
            ServicesSubmap::QosPolicyMaps => {
                let Some(v) = svc.qos_policy_maps.get(key) else {
                    return Ok(());
                };
                path_buf.push_str("services.qos_policy_maps.");
                path_buf.push_str(key);
                project_value(v, &self.segments[3..], path_buf, redacted, out)
            }
            ServicesSubmap::NacUserRoles => {
                let Some(v) = svc.nac_user_roles.get(key) else {
                    return Ok(());
                };
                path_buf.push_str("services.nac_user_roles.");
                path_buf.push_str(key);
                project_value(v, &self.segments[3..], path_buf, redacted, out)
            }
        }
    }
}

fn second_key(segments: &[PathSegment]) -> Option<String> {
    match segments.get(1) {
        Some(PathSegment::Key(k)) => Some(k.clone()),
        _ => None,
    }
}

fn third_key(segments: &[PathSegment]) -> Option<(&str, String)> {
    match (segments.get(1), segments.get(2)) {
        (Some(PathSegment::Key(sub)), Some(PathSegment::Key(k))) => Some((sub.as_str(), k.clone())),
        _ => None,
    }
}

fn compile_jump(segments: &[PathSegment]) -> TopLevelDomainJump {
    let Some(first) = segments.first() else {
        return TopLevelDomainJump::NeverMatches;
    };
    match first {
        PathSegment::Wildcard => TopLevelDomainJump::WildcardRoot,
        PathSegment::Index(_) => TopLevelDomainJump::NeverMatches,
        PathSegment::Key(domain) => match domain.as_str() {
            "system" => TopLevelDomainJump::System,
            "vrfs" => TopLevelDomainJump::Vrfs {
                keyed: second_key(segments),
            },
            "interfaces" => TopLevelDomainJump::Interfaces {
                keyed: second_key(segments),
            },
            "routing" => {
                let keyed = third_key(segments).and_then(|(sub, k)| match sub {
                    "bfd_profiles" => Some((RoutingSubmap::BfdProfiles, k)),
                    "track_objects" => Some((RoutingSubmap::TrackObjects, k)),
                    _ => None,
                });
                TopLevelDomainJump::Routing { keyed }
            }
            "policy" => {
                let keyed = third_key(segments).and_then(|(sub, k)| match sub {
                    "prefix_lists" => Some((PolicySubmap::PrefixLists, k)),
                    "community_lists" => Some((PolicySubmap::CommunityLists, k)),
                    "as_path_lists" => Some((PolicySubmap::AsPathLists, k)),
                    "route_policies" => Some((PolicySubmap::RoutePolicies, k)),
                    "route_conditions" => Some((PolicySubmap::RouteConditions, k)),
                    _ => None,
                });
                TopLevelDomainJump::Policy { keyed }
            }
            "switching" => {
                let vlan_key =
                    third_key(segments).and_then(|(sub, k)| (sub == "vlans").then_some(k));
                TopLevelDomainJump::Switching { vlan_key }
            }
            "security" => {
                let keyed = third_key(segments).and_then(|(sub, k)| match sub {
                    "ipv4_acls" => Some((SecuritySubmap::Ipv4Acls, k)),
                    "ipv6_acls" => Some((SecuritySubmap::Ipv6Acls, k)),
                    "l2_acls" => Some((SecuritySubmap::L2Acls, k)),
                    "network_object_groups" => Some((SecuritySubmap::NetworkObjectGroups, k)),
                    "service_object_groups" => Some((SecuritySubmap::ServiceObjectGroups, k)),
                    "nat_pools" => Some((SecuritySubmap::NatPools, k)),
                    "security_zones" => Some((SecuritySubmap::SecurityZones, k)),
                    "application_groups" => Some((SecuritySubmap::ApplicationGroups, k)),
                    "webfilter_profiles" => Some((SecuritySubmap::WebfilterProfiles, k)),
                    _ => None,
                });
                TopLevelDomainJump::Security { keyed }
            }
            "overlays" => {
                let keyed = third_key(segments).and_then(|(sub, k)| match sub {
                    "vxlan_vnis" => Some((OverlaysSubmap::VxlanVnis, k)),
                    "pbr_policies" => Some((OverlaysSubmap::PbrPolicies, k)),
                    _ => None,
                });
                TopLevelDomainJump::Overlays { keyed }
            }
            "services" => {
                let keyed = third_key(segments).and_then(|(sub, k)| match sub {
                    "lb_pools" => Some((ServicesSubmap::LbPools, k)),
                    "virtual_servers" => Some((ServicesSubmap::VirtualServers, k)),
                    "qos_class_maps" => Some((ServicesSubmap::QosClassMaps, k)),
                    "qos_policy_maps" => Some((ServicesSubmap::QosPolicyMaps, k)),
                    "nac_user_roles" => Some((ServicesSubmap::NacUserRoles, k)),
                    _ => None,
                });
                TopLevelDomainJump::Services { keyed }
            }
            "management" => TopLevelDomainJump::Management,
            "custom" => TopLevelDomainJump::Custom {
                keyed: second_key(segments),
            },
            "secrets" => TopLevelDomainJump::Secrets {
                keyed: second_key(segments),
            },
            "dormant_structures" => TopLevelDomainJump::DormantStructures,
            _ => TopLevelDomainJump::NeverMatches,
        },
    }
}

fn parse_canonical_u16(key: &str) -> Option<u16> {
    let parsed = key.parse::<u16>().ok()?;
    (parsed.to_string() == key).then_some(parsed)
}

fn parse_canonical_u32(key: &str) -> Option<u32> {
    let parsed = key.parse::<u32>().ok()?;
    (parsed.to_string() == key).then_some(parsed)
}

// ---------------------------------------------------------------------------
// Zero-Full-DOM serde::Serializer PathProjector
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct ProjectionError(String);

impl fmt::Display for ProjectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProjectionError {}

impl ser::Error for ProjectionError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

fn push_key_to_path(buf: &mut String, key: &str) -> usize {
    let prev = buf.len();
    if !buf.is_empty() {
        buf.push('.');
    }
    buf.push_str(key);
    prev
}

fn push_index_to_path(buf: &mut String, idx: usize) -> usize {
    let prev = buf.len();
    let _ = write!(buf, "[{idx}]");
    prev
}

fn project_value<T: Serialize + ?Sized>(
    value: &T,
    segments: &[PathSegment],
    path_buf: &mut String,
    redacted: bool,
    out: &mut Vec<(String, String)>,
) -> Result<(), ServerError> {
    let projector = PathProjector {
        segments,
        path_buf,
        redacted,
        out,
    };
    value
        .serialize(projector)
        .map_err(|err| ServerError::Internal(format!("neutral_query projection failed: {err}")))
}

struct PathProjector<'a> {
    segments: &'a [PathSegment],
    path_buf: &'a mut String,
    redacted: bool,
    out: &'a mut Vec<(String, String)>,
}

impl PathProjector<'_> {
    #[inline]
    fn emit_scalar(&mut self, rendered: String) {
        if self.redacted {
            self.out
                .push((self.path_buf.clone(), "<REDACTED>".to_string()));
        } else {
            self.out.push((self.path_buf.clone(), rendered));
        }
    }

    #[inline]
    fn emit_terminal_value(&mut self, val: &Value) {
        if self.redacted {
            if !val.is_null() {
                self.out
                    .push((self.path_buf.clone(), "<REDACTED>".to_string()));
            }
            return;
        }
        if let Ok(json) = serde_json::to_string(val) {
            self.out.push((self.path_buf.clone(), json));
        }
    }
}

impl<'a> ser::Serializer for PathProjector<'a> {
    type Ok = ();
    type Error = ProjectionError;

    type SerializeSeq = SeqProjector<'a>;
    type SerializeTuple = SeqProjector<'a>;
    type SerializeTupleStruct = SeqProjector<'a>;
    type SerializeTupleVariant = TupleVariantProjector<'a>;
    type SerializeMap = MapProjector<'a>;
    type SerializeStruct = StructProjector<'a>;
    type SerializeStructVariant = StructVariantProjector<'a>;

    fn serialize_bool(mut self, v: bool) -> Result<(), ProjectionError> {
        if self.segments.is_empty() {
            self.emit_scalar(v.to_string());
        }
        Ok(())
    }

    fn serialize_i8(mut self, v: i8) -> Result<(), ProjectionError> {
        if self.segments.is_empty() {
            self.emit_scalar(v.to_string());
        }
        Ok(())
    }

    fn serialize_i16(mut self, v: i16) -> Result<(), ProjectionError> {
        if self.segments.is_empty() {
            self.emit_scalar(v.to_string());
        }
        Ok(())
    }

    fn serialize_i32(mut self, v: i32) -> Result<(), ProjectionError> {
        if self.segments.is_empty() {
            self.emit_scalar(v.to_string());
        }
        Ok(())
    }

    fn serialize_i64(mut self, v: i64) -> Result<(), ProjectionError> {
        if self.segments.is_empty() {
            self.emit_scalar(v.to_string());
        }
        Ok(())
    }

    fn serialize_i128(mut self, v: i128) -> Result<(), ProjectionError> {
        if self.segments.is_empty() {
            self.emit_scalar(v.to_string());
        }
        Ok(())
    }

    fn serialize_u8(mut self, v: u8) -> Result<(), ProjectionError> {
        if self.segments.is_empty() {
            self.emit_scalar(v.to_string());
        }
        Ok(())
    }

    fn serialize_u16(mut self, v: u16) -> Result<(), ProjectionError> {
        if self.segments.is_empty() {
            self.emit_scalar(v.to_string());
        }
        Ok(())
    }

    fn serialize_u32(mut self, v: u32) -> Result<(), ProjectionError> {
        if self.segments.is_empty() {
            self.emit_scalar(v.to_string());
        }
        Ok(())
    }

    fn serialize_u64(mut self, v: u64) -> Result<(), ProjectionError> {
        if self.segments.is_empty() {
            self.emit_scalar(v.to_string());
        }
        Ok(())
    }

    fn serialize_u128(mut self, v: u128) -> Result<(), ProjectionError> {
        if self.segments.is_empty() {
            self.emit_scalar(v.to_string());
        }
        Ok(())
    }

    fn serialize_f32(mut self, v: f32) -> Result<(), ProjectionError> {
        if self.segments.is_empty()
            && let Some(num) = serde_json::Number::from_f64(f64::from(v))
        {
            self.emit_scalar(num.to_string());
        }
        Ok(())
    }

    fn serialize_f64(mut self, v: f64) -> Result<(), ProjectionError> {
        if self.segments.is_empty()
            && let Some(num) = serde_json::Number::from_f64(v)
        {
            self.emit_scalar(num.to_string());
        }
        Ok(())
    }

    fn serialize_char(mut self, v: char) -> Result<(), ProjectionError> {
        if self.segments.is_empty() {
            self.emit_scalar(v.to_string());
        }
        Ok(())
    }

    fn serialize_str(mut self, v: &str) -> Result<(), ProjectionError> {
        if self.segments.is_empty() {
            self.emit_scalar(v.to_string());
        }
        Ok(())
    }

    fn serialize_bytes(mut self, v: &[u8]) -> Result<(), ProjectionError> {
        match self.segments.split_first() {
            None => {
                if self.redacted {
                    self.out
                        .push((self.path_buf.clone(), "<REDACTED>".to_string()));
                } else {
                    let arr: Vec<Value> = v.iter().map(|&b| Value::from(b)).collect();
                    self.emit_terminal_value(&Value::Array(arr));
                }
            }
            Some((PathSegment::Index(idx), tail)) => {
                if tail.is_empty()
                    && let Some(&b) = v.get(*idx)
                {
                    let prev = push_index_to_path(self.path_buf, *idx);
                    self.emit_scalar(b.to_string());
                    self.path_buf.truncate(prev);
                }
            }
            Some((PathSegment::Wildcard, tail)) => {
                if tail.is_empty() {
                    for (idx, &b) in v.iter().enumerate() {
                        let prev = push_index_to_path(self.path_buf, idx);
                        self.emit_scalar(b.to_string());
                        self.path_buf.truncate(prev);
                    }
                }
            }
            Some((PathSegment::Key(_), _)) => {}
        }
        Ok(())
    }

    fn serialize_none(self) -> Result<(), ProjectionError> {
        Ok(())
    }

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<(), ProjectionError> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<(), ProjectionError> {
        Ok(())
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<(), ProjectionError> {
        Ok(())
    }

    fn serialize_unit_variant(
        mut self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<(), ProjectionError> {
        if self.segments.is_empty() {
            self.emit_scalar(variant.to_string());
        }
        Ok(())
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<(), ProjectionError> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        mut self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<(), ProjectionError> {
        match self.segments.split_first() {
            None => {
                if self.redacted {
                    self.out
                        .push((self.path_buf.clone(), "<REDACTED>".to_string()));
                    return Ok(());
                }
                let inner = serde_json::to_value(value).map_err(ser::Error::custom)?;
                let mut map = serde_json::Map::with_capacity(1);
                map.insert(variant.to_string(), inner);
                self.emit_terminal_value(&Value::Object(map));
                Ok(())
            }
            Some((PathSegment::Key(target), tail)) if target == variant => {
                let prev = push_key_to_path(self.path_buf, variant);
                let next_redacted = self.redacted || is_secret_key(variant);
                let res = value.serialize(PathProjector {
                    segments: tail,
                    path_buf: self.path_buf,
                    redacted: next_redacted,
                    out: self.out,
                });
                self.path_buf.truncate(prev);
                res
            }
            Some((PathSegment::Wildcard, tail)) => {
                let prev = push_key_to_path(self.path_buf, variant);
                let next_redacted = self.redacted || is_secret_key(variant);
                let res = value.serialize(PathProjector {
                    segments: tail,
                    path_buf: self.path_buf,
                    redacted: next_redacted,
                    out: self.out,
                });
                self.path_buf.truncate(prev);
                res
            }
            Some(_) => Ok(()),
        }
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<SeqProjector<'a>, ProjectionError> {
        Ok(SeqProjector::new(self, len))
    }

    fn serialize_tuple(self, len: usize) -> Result<SeqProjector<'a>, ProjectionError> {
        Ok(SeqProjector::new(self, Some(len)))
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<SeqProjector<'a>, ProjectionError> {
        Ok(SeqProjector::new(self, Some(len)))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<TupleVariantProjector<'a>, ProjectionError> {
        match self.segments.split_first() {
            None => {
                if self.redacted {
                    self.out
                        .push((self.path_buf.clone(), "<REDACTED>".to_string()));
                    Ok(TupleVariantProjector::Skip)
                } else {
                    Ok(TupleVariantProjector::TerminalCollect {
                        variant,
                        elems: Vec::with_capacity(len),
                        path_buf: self.path_buf,
                        out: self.out,
                    })
                }
            }
            Some((PathSegment::Key(target), tail)) if target == variant => {
                let prev_len = push_key_to_path(self.path_buf, variant);
                let next_redacted = self.redacted || is_secret_key(variant);
                let inner = SeqProjector::new(
                    PathProjector {
                        segments: tail,
                        path_buf: self.path_buf,
                        redacted: next_redacted,
                        out: self.out,
                    },
                    Some(len),
                );
                Ok(TupleVariantProjector::Traverse { inner, prev_len })
            }
            Some((PathSegment::Wildcard, tail)) => {
                let prev_len = push_key_to_path(self.path_buf, variant);
                let next_redacted = self.redacted || is_secret_key(variant);
                let inner = SeqProjector::new(
                    PathProjector {
                        segments: tail,
                        path_buf: self.path_buf,
                        redacted: next_redacted,
                        out: self.out,
                    },
                    Some(len),
                );
                Ok(TupleVariantProjector::Traverse { inner, prev_len })
            }
            Some(_) => Ok(TupleVariantProjector::Skip),
        }
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<MapProjector<'a>, ProjectionError> {
        Ok(MapProjector::new(self))
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<StructProjector<'a>, ProjectionError> {
        Ok(StructProjector::new(self))
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<StructVariantProjector<'a>, ProjectionError> {
        match self.segments.split_first() {
            None => {
                if self.redacted {
                    self.out
                        .push((self.path_buf.clone(), "<REDACTED>".to_string()));
                    Ok(StructVariantProjector::Skip)
                } else {
                    Ok(StructVariantProjector::TerminalCollect {
                        variant,
                        fields: serde_json::Map::new(),
                        path_buf: self.path_buf,
                        out: self.out,
                    })
                }
            }
            Some((PathSegment::Key(target), tail)) if target == variant => {
                let prev_len = push_key_to_path(self.path_buf, variant);
                let next_redacted = self.redacted || is_secret_key(variant);
                let inner = StructProjector::new(PathProjector {
                    segments: tail,
                    path_buf: self.path_buf,
                    redacted: next_redacted,
                    out: self.out,
                });
                Ok(StructVariantProjector::Traverse { inner, prev_len })
            }
            Some((PathSegment::Wildcard, tail)) => {
                let prev_len = push_key_to_path(self.path_buf, variant);
                let next_redacted = self.redacted || is_secret_key(variant);
                let inner = StructProjector::new(PathProjector {
                    segments: tail,
                    path_buf: self.path_buf,
                    redacted: next_redacted,
                    out: self.out,
                });
                Ok(StructVariantProjector::Traverse { inner, prev_len })
            }
            Some(_) => Ok(StructVariantProjector::Skip),
        }
    }
}

// ---------------------------------------------------------------------------
// Seq / Tuple / TupleStruct Projector
// ---------------------------------------------------------------------------

enum SeqProjector<'a> {
    Skip,
    TerminalCollect {
        elems: Vec<Value>,
        path_buf: &'a mut String,
        out: &'a mut Vec<(String, String)>,
    },
    Index {
        target: usize,
        cur: usize,
        tail: &'a [PathSegment],
        path_buf: &'a mut String,
        redacted: bool,
        out: &'a mut Vec<(String, String)>,
    },
    Wildcard {
        cur: usize,
        tail: &'a [PathSegment],
        path_buf: &'a mut String,
        redacted: bool,
        out: &'a mut Vec<(String, String)>,
    },
}

impl<'a> SeqProjector<'a> {
    #[allow(clippy::needless_pass_by_value)]
    fn new(p: PathProjector<'a>, len: Option<usize>) -> Self {
        match p.segments.split_first() {
            None => {
                if p.redacted {
                    p.out.push((p.path_buf.clone(), "<REDACTED>".to_string()));
                    Self::Skip
                } else {
                    Self::TerminalCollect {
                        elems: Vec::with_capacity(len.unwrap_or(0)),
                        path_buf: p.path_buf,
                        out: p.out,
                    }
                }
            }
            Some((PathSegment::Index(target), tail)) => Self::Index {
                target: *target,
                cur: 0,
                tail,
                path_buf: p.path_buf,
                redacted: p.redacted,
                out: p.out,
            },
            Some((PathSegment::Wildcard, tail)) => Self::Wildcard {
                cur: 0,
                tail,
                path_buf: p.path_buf,
                redacted: p.redacted,
                out: p.out,
            },
            Some((PathSegment::Key(_), _)) => Self::Skip,
        }
    }

    fn push_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), ProjectionError> {
        match self {
            Self::Skip => Ok(()),
            Self::TerminalCollect { elems, .. } => {
                let v = serde_json::to_value(value).map_err(ser::Error::custom)?;
                elems.push(v);
                Ok(())
            }
            Self::Index {
                target,
                cur,
                tail,
                path_buf,
                redacted,
                out,
            } => {
                let idx = *cur;
                *cur += 1;
                if idx != *target {
                    return Ok(());
                }
                let prev = push_index_to_path(path_buf, idx);
                let res = value.serialize(PathProjector {
                    segments: tail,
                    path_buf,
                    redacted: *redacted,
                    out,
                });
                path_buf.truncate(prev);
                res
            }
            Self::Wildcard {
                cur,
                tail,
                path_buf,
                redacted,
                out,
            } => {
                let idx = *cur;
                *cur += 1;
                let prev = push_index_to_path(path_buf, idx);
                let res = value.serialize(PathProjector {
                    segments: tail,
                    path_buf,
                    redacted: *redacted,
                    out,
                });
                path_buf.truncate(prev);
                res
            }
        }
    }

    fn finish(self) {
        if let Self::TerminalCollect {
            elems,
            path_buf,
            out,
        } = self
            && let Ok(json) = serde_json::to_string(&Value::Array(elems))
        {
            out.push((path_buf.clone(), json));
        }
    }

    fn truncate_path(&mut self, prev_len: usize) {
        match self {
            Self::Skip => {}
            Self::TerminalCollect { path_buf, .. }
            | Self::Index { path_buf, .. }
            | Self::Wildcard { path_buf, .. } => path_buf.truncate(prev_len),
        }
    }
}

impl SerializeSeq for SeqProjector<'_> {
    type Ok = ();
    type Error = ProjectionError;

    fn serialize_element<T: Serialize + ?Sized>(
        &mut self,
        value: &T,
    ) -> Result<(), ProjectionError> {
        self.push_element(value)
    }

    fn end(self) -> Result<(), ProjectionError> {
        self.finish();
        Ok(())
    }
}

impl SerializeTuple for SeqProjector<'_> {
    type Ok = ();
    type Error = ProjectionError;

    fn serialize_element<T: Serialize + ?Sized>(
        &mut self,
        value: &T,
    ) -> Result<(), ProjectionError> {
        self.push_element(value)
    }

    fn end(self) -> Result<(), ProjectionError> {
        self.finish();
        Ok(())
    }
}

impl SerializeTupleStruct for SeqProjector<'_> {
    type Ok = ();
    type Error = ProjectionError;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), ProjectionError> {
        self.push_element(value)
    }

    fn end(self) -> Result<(), ProjectionError> {
        self.finish();
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// TupleVariant Projector
// ---------------------------------------------------------------------------

enum TupleVariantProjector<'a> {
    Skip,
    TerminalCollect {
        variant: &'static str,
        elems: Vec<Value>,
        path_buf: &'a mut String,
        out: &'a mut Vec<(String, String)>,
    },
    Traverse {
        inner: SeqProjector<'a>,
        prev_len: usize,
    },
}

impl SerializeTupleVariant for TupleVariantProjector<'_> {
    type Ok = ();
    type Error = ProjectionError;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), ProjectionError> {
        match self {
            Self::Skip => Ok(()),
            Self::TerminalCollect { elems, .. } => {
                let v = serde_json::to_value(value).map_err(ser::Error::custom)?;
                elems.push(v);
                Ok(())
            }
            Self::Traverse { inner, .. } => inner.push_element(value),
        }
    }

    fn end(self) -> Result<(), ProjectionError> {
        match self {
            Self::Skip => Ok(()),
            Self::TerminalCollect {
                variant,
                elems,
                path_buf,
                out,
            } => {
                let mut map = serde_json::Map::with_capacity(1);
                map.insert(variant.to_string(), Value::Array(elems));
                if let Ok(json) = serde_json::to_string(&Value::Object(map)) {
                    out.push((path_buf.clone(), json));
                }
                Ok(())
            }
            Self::Traverse {
                mut inner,
                prev_len,
            } => {
                inner.truncate_path(prev_len);
                inner.finish();
                Ok(())
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Struct Projector
// ---------------------------------------------------------------------------

enum StructProjector<'a> {
    Skip,
    TerminalCollect {
        fields: serde_json::Map<String, Value>,
        path_buf: &'a mut String,
        out: &'a mut Vec<(String, String)>,
    },
    Key {
        target: &'a str,
        tail: &'a [PathSegment],
        path_buf: &'a mut String,
        redacted: bool,
        out: &'a mut Vec<(String, String)>,
    },
    Wildcard {
        tail: &'a [PathSegment],
        path_buf: &'a mut String,
        redacted: bool,
        out: &'a mut Vec<(String, String)>,
    },
}

impl<'a> StructProjector<'a> {
    #[allow(clippy::needless_pass_by_value)]
    fn new(p: PathProjector<'a>) -> Self {
        match p.segments.split_first() {
            None => {
                if p.redacted {
                    p.out.push((p.path_buf.clone(), "<REDACTED>".to_string()));
                    Self::Skip
                } else {
                    Self::TerminalCollect {
                        fields: serde_json::Map::new(),
                        path_buf: p.path_buf,
                        out: p.out,
                    }
                }
            }
            Some((PathSegment::Key(target), tail)) => Self::Key {
                target: target.as_str(),
                tail,
                path_buf: p.path_buf,
                redacted: p.redacted,
                out: p.out,
            },
            Some((PathSegment::Wildcard, tail)) => Self::Wildcard {
                tail,
                path_buf: p.path_buf,
                redacted: p.redacted,
                out: p.out,
            },
            Some((PathSegment::Index(_), _)) => Self::Skip,
        }
    }

    fn push_field<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), ProjectionError> {
        match self {
            Self::Skip => Ok(()),
            Self::TerminalCollect { fields, .. } => {
                let v = serde_json::to_value(value).map_err(ser::Error::custom)?;
                fields.insert(key.to_string(), v);
                Ok(())
            }
            Self::Key {
                target,
                tail,
                path_buf,
                redacted,
                out,
            } => {
                if key != *target {
                    return Ok(());
                }
                let prev = push_key_to_path(path_buf, key);
                let next_redacted = *redacted || is_secret_key(key);
                let res = value.serialize(PathProjector {
                    segments: tail,
                    path_buf,
                    redacted: next_redacted,
                    out,
                });
                path_buf.truncate(prev);
                res
            }
            Self::Wildcard {
                tail,
                path_buf,
                redacted,
                out,
            } => {
                let prev = push_key_to_path(path_buf, key);
                let next_redacted = *redacted || is_secret_key(key);
                let res = value.serialize(PathProjector {
                    segments: tail,
                    path_buf,
                    redacted: next_redacted,
                    out,
                });
                path_buf.truncate(prev);
                res
            }
        }
    }

    fn finish(self) {
        if let Self::TerminalCollect {
            fields,
            path_buf,
            out,
        } = self
            && let Ok(json) = serde_json::to_string(&Value::Object(fields))
        {
            out.push((path_buf.clone(), json));
        }
    }

    fn truncate_path(&mut self, prev_len: usize) {
        match self {
            Self::Skip => {}
            Self::TerminalCollect { path_buf, .. }
            | Self::Key { path_buf, .. }
            | Self::Wildcard { path_buf, .. } => path_buf.truncate(prev_len),
        }
    }
}

impl SerializeStruct for StructProjector<'_> {
    type Ok = ();
    type Error = ProjectionError;

    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), ProjectionError> {
        self.push_field(key, value)
    }

    fn end(self) -> Result<(), ProjectionError> {
        self.finish();
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// StructVariant Projector
// ---------------------------------------------------------------------------

enum StructVariantProjector<'a> {
    Skip,
    TerminalCollect {
        variant: &'static str,
        fields: serde_json::Map<String, Value>,
        path_buf: &'a mut String,
        out: &'a mut Vec<(String, String)>,
    },
    Traverse {
        inner: StructProjector<'a>,
        prev_len: usize,
    },
}

impl SerializeStructVariant for StructVariantProjector<'_> {
    type Ok = ();
    type Error = ProjectionError;

    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), ProjectionError> {
        match self {
            Self::Skip => Ok(()),
            Self::TerminalCollect { fields, .. } => {
                let v = serde_json::to_value(value).map_err(ser::Error::custom)?;
                fields.insert(key.to_string(), v);
                Ok(())
            }
            Self::Traverse { inner, .. } => inner.push_field(key, value),
        }
    }

    fn end(self) -> Result<(), ProjectionError> {
        match self {
            Self::Skip => Ok(()),
            Self::TerminalCollect {
                variant,
                fields,
                path_buf,
                out,
            } => {
                let mut map = serde_json::Map::with_capacity(1);
                map.insert(variant.to_string(), Value::Object(fields));
                if let Ok(json) = serde_json::to_string(&Value::Object(map)) {
                    out.push((path_buf.clone(), json));
                }
                Ok(())
            }
            Self::Traverse {
                mut inner,
                prev_len,
            } => {
                inner.truncate_path(prev_len);
                inner.finish();
                Ok(())
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Map Projector + KeyStringSerializer
// ---------------------------------------------------------------------------

enum MapProjector<'a> {
    Skip,
    TerminalCollect {
        fields: serde_json::Map<String, Value>,
        pending_key: Option<String>,
        path_buf: &'a mut String,
        out: &'a mut Vec<(String, String)>,
    },
    Key {
        target: &'a str,
        matched_key: bool,
        tail: &'a [PathSegment],
        path_buf: &'a mut String,
        redacted: bool,
        out: &'a mut Vec<(String, String)>,
    },
    Wildcard {
        pending_key: Option<String>,
        tail: &'a [PathSegment],
        path_buf: &'a mut String,
        redacted: bool,
        out: &'a mut Vec<(String, String)>,
    },
}

impl<'a> MapProjector<'a> {
    #[allow(clippy::needless_pass_by_value)]
    fn new(p: PathProjector<'a>) -> Self {
        match p.segments.split_first() {
            None => {
                if p.redacted {
                    p.out.push((p.path_buf.clone(), "<REDACTED>".to_string()));
                    Self::Skip
                } else {
                    Self::TerminalCollect {
                        fields: serde_json::Map::new(),
                        pending_key: None,
                        path_buf: p.path_buf,
                        out: p.out,
                    }
                }
            }
            Some((PathSegment::Key(target), tail)) => Self::Key {
                target: target.as_str(),
                matched_key: false,
                tail,
                path_buf: p.path_buf,
                redacted: p.redacted,
                out: p.out,
            },
            Some((PathSegment::Wildcard, tail)) => Self::Wildcard {
                pending_key: None,
                tail,
                path_buf: p.path_buf,
                redacted: p.redacted,
                out: p.out,
            },
            Some((PathSegment::Index(_), _)) => Self::Skip,
        }
    }
}

impl SerializeMap for MapProjector<'_> {
    type Ok = ();
    type Error = ProjectionError;

    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), ProjectionError> {
        match self {
            Self::Skip => Ok(()),
            Self::TerminalCollect { pending_key, .. } | Self::Wildcard { pending_key, .. } => {
                *pending_key = Some(key.serialize(KeyStringSerializer)?);
                Ok(())
            }
            Self::Key {
                target,
                matched_key,
                ..
            } => {
                let k = key.serialize(KeyStringSerializer)?;
                *matched_key = k == *target;
                Ok(())
            }
        }
    }

    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), ProjectionError> {
        match self {
            Self::Skip => Ok(()),
            Self::TerminalCollect {
                fields,
                pending_key,
                ..
            } => {
                let k = pending_key.take().ok_or_else(|| {
                    ser::Error::custom("serialize_value called before serialize_key")
                })?;
                let v = serde_json::to_value(value).map_err(ser::Error::custom)?;
                fields.insert(k, v);
                Ok(())
            }
            Self::Key {
                target,
                matched_key,
                tail,
                path_buf,
                redacted,
                out,
            } => {
                if !*matched_key {
                    return Ok(());
                }
                *matched_key = false;
                let prev = push_key_to_path(path_buf, target);
                let next_redacted = *redacted || is_secret_key(target);
                let res = value.serialize(PathProjector {
                    segments: tail,
                    path_buf,
                    redacted: next_redacted,
                    out,
                });
                path_buf.truncate(prev);
                res
            }
            Self::Wildcard {
                pending_key,
                tail,
                path_buf,
                redacted,
                out,
            } => {
                let k = pending_key.take().ok_or_else(|| {
                    ser::Error::custom("serialize_value called before serialize_key")
                })?;
                let prev = push_key_to_path(path_buf, &k);
                let next_redacted = *redacted || is_secret_key(&k);
                let res = value.serialize(PathProjector {
                    segments: tail,
                    path_buf,
                    redacted: next_redacted,
                    out,
                });
                path_buf.truncate(prev);
                res
            }
        }
    }

    fn end(self) -> Result<(), ProjectionError> {
        match self {
            Self::Skip | Self::Key { .. } | Self::Wildcard { .. } => Ok(()),
            Self::TerminalCollect {
                fields,
                path_buf,
                out,
                ..
            } => {
                if let Ok(json) = serde_json::to_string(&Value::Object(fields)) {
                    out.push((path_buf.clone(), json));
                }
                Ok(())
            }
        }
    }
}

/// Minimal `serde::Serializer` matching `serde_json`'s map-key string conversion.
struct KeyStringSerializer;

impl ser::Serializer for KeyStringSerializer {
    type Ok = String;
    type Error = ProjectionError;

    type SerializeSeq = ser::Impossible<String, ProjectionError>;
    type SerializeTuple = ser::Impossible<String, ProjectionError>;
    type SerializeTupleStruct = ser::Impossible<String, ProjectionError>;
    type SerializeTupleVariant = ser::Impossible<String, ProjectionError>;
    type SerializeMap = ser::Impossible<String, ProjectionError>;
    type SerializeStruct = ser::Impossible<String, ProjectionError>;
    type SerializeStructVariant = ser::Impossible<String, ProjectionError>;

    fn serialize_bool(self, v: bool) -> Result<String, ProjectionError> {
        Ok(v.to_string())
    }

    fn serialize_i8(self, v: i8) -> Result<String, ProjectionError> {
        Ok(v.to_string())
    }

    fn serialize_i16(self, v: i16) -> Result<String, ProjectionError> {
        Ok(v.to_string())
    }

    fn serialize_i32(self, v: i32) -> Result<String, ProjectionError> {
        Ok(v.to_string())
    }

    fn serialize_i64(self, v: i64) -> Result<String, ProjectionError> {
        Ok(v.to_string())
    }

    fn serialize_i128(self, v: i128) -> Result<String, ProjectionError> {
        Ok(v.to_string())
    }

    fn serialize_u8(self, v: u8) -> Result<String, ProjectionError> {
        Ok(v.to_string())
    }

    fn serialize_u16(self, v: u16) -> Result<String, ProjectionError> {
        Ok(v.to_string())
    }

    fn serialize_u32(self, v: u32) -> Result<String, ProjectionError> {
        Ok(v.to_string())
    }

    fn serialize_u64(self, v: u64) -> Result<String, ProjectionError> {
        Ok(v.to_string())
    }

    fn serialize_u128(self, v: u128) -> Result<String, ProjectionError> {
        Ok(v.to_string())
    }

    fn serialize_f32(self, _v: f32) -> Result<String, ProjectionError> {
        Err(ProjectionError("key must be a string".to_string()))
    }

    fn serialize_f64(self, _v: f64) -> Result<String, ProjectionError> {
        Err(ProjectionError("key must be a string".to_string()))
    }

    fn serialize_char(self, v: char) -> Result<String, ProjectionError> {
        Ok(v.to_string())
    }

    fn serialize_str(self, v: &str) -> Result<String, ProjectionError> {
        Ok(v.to_string())
    }

    fn serialize_bytes(self, _v: &[u8]) -> Result<String, ProjectionError> {
        Err(ProjectionError("key must be a string".to_string()))
    }

    fn serialize_none(self) -> Result<String, ProjectionError> {
        Err(ProjectionError("key must be a string".to_string()))
    }

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<String, ProjectionError> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<String, ProjectionError> {
        Err(ProjectionError("key must be a string".to_string()))
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<String, ProjectionError> {
        Err(ProjectionError("key must be a string".to_string()))
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<String, ProjectionError> {
        Ok(variant.to_string())
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<String, ProjectionError> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _value: &T,
    ) -> Result<String, ProjectionError> {
        Err(ProjectionError("key must be a string".to_string()))
    }

    fn serialize_seq(self, _len: Option<usize>) -> Result<Self::SerializeSeq, ProjectionError> {
        Err(ProjectionError("key must be a string".to_string()))
    }

    fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, ProjectionError> {
        Err(ProjectionError("key must be a string".to_string()))
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, ProjectionError> {
        Err(ProjectionError("key must be a string".to_string()))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, ProjectionError> {
        Err(ProjectionError("key must be a string".to_string()))
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, ProjectionError> {
        Err(ProjectionError("key must be a string".to_string()))
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, ProjectionError> {
        Err(ProjectionError("key must be a string".to_string()))
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, ProjectionError> {
        Err(ProjectionError("key must be a string".to_string()))
    }
}

// ---------------------------------------------------------------------------
// Unit Tests & 100% Reflection Equivalence Oracle
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_codecs::lower_tree;
    use hier_config_core::{Platform, Tree};
    use hier_config_ir::{
        DeviceConfig, NeutralConfig, ResidualConfig, SecretValue, StructureId, StructureKind,
    };
    use serde_json::json;

    fn append_key_path_ref(base: &str, key: &str) -> String {
        if base.is_empty() {
            key.to_string()
        } else {
            format!("{base}.{key}")
        }
    }

    fn format_leaf_value_ref(val: &Value, redacted: bool) -> Option<String> {
        if redacted {
            return match val {
                Value::Null => None,
                _ => Some("<REDACTED>".to_string()),
            };
        }
        match val {
            Value::Null => None,
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            Value::Array(_) | Value::Object(_) => serde_json::to_string(val).ok(),
        }
    }

    fn collect_neutral_matches_ref(
        current: &Value,
        segments: &[PathSegment],
        resolved_path: &str,
        redacted: bool,
        out: &mut Vec<(String, String)>,
    ) {
        let Some((head, tail)) = segments.split_first() else {
            if let Some(rendered) = format_leaf_value_ref(current, redacted) {
                out.push((resolved_path.to_string(), rendered));
            }
            return;
        };

        match head {
            PathSegment::Key(key) => {
                if let Value::Object(map) = current
                    && let Some(next) = map.get(key)
                {
                    let next_path = append_key_path_ref(resolved_path, key);
                    let next_redacted = redacted || is_secret_key(key);
                    collect_neutral_matches_ref(next, tail, &next_path, next_redacted, out);
                }
            }
            PathSegment::Wildcard => match current {
                Value::Object(map) => {
                    for (k, v) in map {
                        let next_path = append_key_path_ref(resolved_path, k);
                        let next_redacted = redacted || is_secret_key(k);
                        collect_neutral_matches_ref(v, tail, &next_path, next_redacted, out);
                    }
                }
                Value::Array(arr) => {
                    for (idx, v) in arr.iter().enumerate() {
                        let next_path = format!("{resolved_path}[{idx}]");
                        collect_neutral_matches_ref(v, tail, &next_path, redacted, out);
                    }
                }
                _ => {}
            },
            PathSegment::Index(idx) => {
                if let Value::Array(arr) = current
                    && let Some(v) = arr.get(*idx)
                {
                    let next_path = format!("{resolved_path}[{idx}]");
                    collect_neutral_matches_ref(v, tail, &next_path, redacted, out);
                }
            }
        }
    }

    fn reference_evaluate_device(
        dev: &NeutralDeviceConfig,
        path_str: &str,
    ) -> Vec<(String, String)> {
        let segments = parse_neutral_path(path_str).expect("valid path");
        let mut neutral_val = serde_json::to_value(&dev.neutral).expect("to_value");
        if path_str.trim().starts_with("dormant_structures")
            && let Some(obj) = neutral_val.as_object_mut()
            && obj
                .get("dormant_structures")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty)
        {
            let graph = StructureGraph::from_device(dev);
            let unused = graph.unused_structures(dev.neutral.dormant_structures.as_deref());
            if !unused.is_empty() {
                obj.insert(
                    "dormant_structures".to_string(),
                    serde_json::to_value(&unused).unwrap_or_else(|_| Value::Array(Vec::new())),
                );
            }
        }
        let mut out = Vec::new();
        collect_neutral_matches_ref(&neutral_val, &segments, "", false, &mut out);
        out
    }

    fn rich_test_device() -> NeutralDeviceConfig {
        let cfg = r"hostname spine-01
ntp server 192.0.2.123
ntp server 192.0.2.124
snmp-server community SUPER_SECRET_RW rw
!
vrf instance PROD
!
vlan 100
   name USERS
!
ip access-list UNUSED_ACL
   10 permit ip any any
!
ip access-list INGRESS_ACL
   10 permit tcp any any eq 443
!
ip prefix-list PL_DEFAULT
   seq 10 permit 0.0.0.0/0
!
route-map RM_EXPORT permit 10
   match ip address prefix-list PL_DEFAULT
!
interface Ethernet1
   mtu 9216
   ip address 10.0.0.1/31
   ip access-group INGRESS_ACL in
!
interface Ethernet2
   mtu 1500
   vrf PROD
   ip address 10.0.1.1/31
!
router bgp 65001
   router-id 10.255.0.1
   neighbor 10.0.0.0 remote-as 65000
   neighbor 10.0.0.2 remote-as 65002
!
";
        let tree = Tree::from_str(Platform::AristaEos, cfg).expect("parse arista eos");
        let mut dev = lower_tree(&tree).expect("lower arista eos");
        let mut custom = BTreeMap::new();
        custom.insert(
            "avd".to_string(),
            json!({
                "fabric": "dc1",
                "api_token": "plain-token-value",
                "tags": ["spine", "core"],
                "nested": { "count": 42, "enabled": true, "empty": null }
            }),
        );
        dev.neutral.custom = Some(Box::new(custom));

        let mut secrets = BTreeMap::new();
        secrets.insert("tacacs_key".to_string(), SecretValue::new("top-secret-key"));
        dev.neutral.secrets = Some(Box::new(secrets));
        dev
    }

    #[test]
    fn reflection_equivalence_oracle_across_diverse_paths() {
        let dev = rich_test_device();
        let paths = [
            "system",
            "system.hostname",
            "system.*",
            "vrfs",
            "vrfs.PROD",
            "vrfs.PROD.name",
            "vrfs.DOES_NOT_EXIST",
            "vrfs.*",
            "interfaces.*.mtu",
            "interfaces.Ethernet1.mtu",
            "interfaces.Ethernet1.*",
            "interfaces.Ethernet99.mtu",
            "management.time_and_naming.ntp_servers[*].address",
            "management.time_and_naming.ntp_servers[0].address",
            "management.time_and_naming.ntp_servers[1].address",
            "management.time_and_naming.ntp_servers[99].address",
            "management.observability.snmp.communities[*].community",
            "management.observability.snmp.communities[0]",
            "routing.bgp_processes[*].neighbors[*].remote_as",
            "routing.bgp_processes[0].local_as",
            "routing.bgp_processes[*].neighbors.10.0.0.0.remote_as",
            "policy.prefix_lists.PL_DEFAULT",
            "policy.route_policies.RM_EXPORT",
            "policy.*.RM_EXPORT",
            "switching.vlans.100.name",
            "switching.vlans.0100.name",
            "switching.vlans.*.name",
            "security.ipv4_acls.INGRESS_ACL.name",
            "security.ipv4_acls.*.name",
            "dormant_structures[*].name",
            "dormant_structures[0].kind",
            "dormant_structures",
            "custom.avd.fabric",
            "custom.avd.api_token",
            "custom.avd.tags[*]",
            "custom.avd.tags[1]",
            "custom.avd.nested.*",
            "secrets",
            "secrets.tacacs_key",
            "secrets.*",
            "*",
            "*.hostname",
            "nonexistent_domain.foo",
            "[0]",
        ];

        for path in paths {
            let plan = NeutralPathPlan::compile(path).expect("compile path");
            let mut actual = Vec::new();
            plan.evaluate_device(&dev, &mut actual)
                .expect("evaluate_device");
            let expected = reference_evaluate_device(&dev, path);
            assert_eq!(
                actual, expected,
                "NeutralPathPlan diverged from serde_json::to_value reflection on path '{path}'"
            );
        }

        // Verify secret values never appear in clear text
        let token_plan = NeutralPathPlan::compile("custom.avd.api_token").expect("compile");
        let mut token_matches = Vec::new();
        token_plan
            .evaluate_device(&dev, &mut token_matches)
            .expect("eval");
        assert_eq!(
            token_matches,
            vec![("custom.avd.api_token".to_string(), "<REDACTED>".to_string())]
        );

        let sec_plan = NeutralPathPlan::compile("secrets.tacacs_key").expect("compile");
        let mut sec_matches = Vec::new();
        sec_plan
            .evaluate_device(&dev, &mut sec_matches)
            .expect("eval");
        assert_eq!(
            sec_matches,
            vec![("secrets.tacacs_key".to_string(), "<REDACTED>".to_string())]
        );
    }

    #[test]
    fn reflection_equivalence_on_empty_and_partial_neutral_configs() {
        let empty = DeviceConfig::new(NeutralConfig::new(), ResidualConfig::default());
        for path in [
            "system.hostname",
            "vrfs.*",
            "interfaces.*.mtu",
            "routing.bgp_processes[*].local_as",
            "policy.route_policies.*",
            "switching.vlans.*",
            "security.ipv4_acls.*",
            "overlays.vxlan_vnis.*",
            "services.virtual_servers.*",
            "management.time_and_naming.ntp_servers[*].address",
            "custom.*",
            "secrets.*",
            "dormant_structures[*].name",
            "*",
        ] {
            let plan = NeutralPathPlan::compile(path).expect("compile");
            let mut actual = Vec::new();
            plan.evaluate_device(&empty, &mut actual).expect("eval");
            let expected = reference_evaluate_device(&empty, path);
            assert_eq!(actual, expected, "empty config mismatch for path '{path}'");
        }

        // Device with explicit dormant_structures populated
        let mut with_dormant = NeutralConfig::new().with_hostname("dormant-r1");
        let mut ds = BTreeSet::new();
        ds.insert(StructureId::new(StructureKind::Ipv4Acl, "OLD_ACL"));
        with_dormant.dormant_structures = Some(Box::new(ds));
        let dormant_dev = DeviceConfig::new(with_dormant, ResidualConfig::default());
        for path in [
            "dormant_structures[*].name",
            "dormant_structures[0].kind",
            "dormant_structures",
        ] {
            let plan = NeutralPathPlan::compile(path).expect("compile");
            let mut actual = Vec::new();
            plan.evaluate_device(&dormant_dev, &mut actual)
                .expect("eval");
            let expected = reference_evaluate_device(&dormant_dev, path);
            assert_eq!(
                actual, expected,
                "dormant config mismatch for path '{path}'"
            );
        }
    }

    #[test]
    fn distinct_accumulator_matches_expected_ranking_and_sample_truncation() {
        let mut acc = NeutralDistinctAccumulator::default();
        for i in 0..7 {
            acc.push(&format!("leaf-{i:02}"), "192.0.2.123".to_string());
        }
        acc.push("leaf-00", "192.0.2.123".to_string());
        acc.push("spine-01", "10.0.0.1".to_string());

        let tbl = acc.into_table();
        assert_eq!(tbl.len(), 2);
        let rows = tbl.rows();
        assert_eq!(
            rows[0]
                .get("Value")
                .and_then(hier_config_questions_core::AnswerValue::as_str),
            Some("192.0.2.123")
        );
        assert_eq!(
            rows[0]
                .get("DeviceCount")
                .and_then(hier_config_questions_core::AnswerValue::as_i64),
            Some(7)
        );
        assert_eq!(
            rows[0]
                .get("MatchCount")
                .and_then(hier_config_questions_core::AnswerValue::as_i64),
            Some(8)
        );
        assert_eq!(
            rows[0]
                .get("SampleNodes")
                .and_then(hier_config_questions_core::AnswerValue::as_str),
            Some("leaf-00, leaf-01, leaf-02, leaf-03, leaf-04 (+2 more)")
        );
        assert_eq!(
            rows[1]
                .get("Value")
                .and_then(hier_config_questions_core::AnswerValue::as_str),
            Some("10.0.0.1")
        );
        assert_eq!(
            rows[1]
                .get("DeviceCount")
                .and_then(hier_config_questions_core::AnswerValue::as_i64),
            Some(1)
        );
    }

    #[test]
    fn seeded_splitmix64_reflection_equivalence_oracle() {
        fn splitmix64(state: &mut u64) -> u64 {
            *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = *state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        let dev = rich_test_device();
        let top_domains = [
            "system",
            "vrfs",
            "interfaces",
            "routing",
            "policy",
            "switching",
            "security",
            "overlays",
            "services",
            "management",
            "custom",
            "secrets",
            "dormant_structures",
            "*",
        ];
        let keys = [
            "hostname",
            "PROD",
            "Ethernet1",
            "Ethernet2",
            "mtu",
            "bgp_processes",
            "neighbors",
            "remote_as",
            "prefix_lists",
            "route_policies",
            "PL_DEFAULT",
            "RM_EXPORT",
            "vlans",
            "100",
            "ipv4_acls",
            "INGRESS_ACL",
            "time_and_naming",
            "ntp_servers",
            "address",
            "observability",
            "snmp",
            "communities",
            "community",
            "avd",
            "api_token",
            "tags",
            "nested",
            "tacacs_key",
            "name",
            "kind",
            "missing_key",
            "*",
            "[*]",
            "[0]",
            "[1]",
            "[2]",
        ];

        let mut rng = 0x517c_c1b7_2722_0a95_u64;
        for _ in 0..250 {
            let depth = 1 + usize::try_from(splitmix64(&mut rng) % 4).unwrap_or(1);
            let d0 = top_domains
                [usize::try_from(splitmix64(&mut rng) % (top_domains.len() as u64)).unwrap_or(0)];
            let mut path = d0.to_string();
            for _ in 1..depth {
                let seg =
                    keys[usize::try_from(splitmix64(&mut rng) % (keys.len() as u64)).unwrap_or(0)];
                if !seg.starts_with('[') {
                    path.push('.');
                }
                path.push_str(seg);
            }
            let plan = NeutralPathPlan::compile(&path).expect("compile generated path");
            let mut actual = Vec::new();
            plan.evaluate_device(&dev, &mut actual)
                .expect("eval generated");
            let expected = reference_evaluate_device(&dev, &path);
            assert_eq!(
                actual, expected,
                "seeded SplitMix64 oracle mismatch on generated path '{path}'"
            );
        }
    }
}
