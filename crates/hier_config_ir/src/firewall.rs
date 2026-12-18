//! Vendor-neutral Security Zone, Zone Policy Rule, and Stateful Firewall Session
//! configuration primitives.

use crate::catalog::SharedStrSet;
use crate::primitives::{IpPrefix, IpProtocol, PortRange};
use crate::schema::AclAction;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const fn default_true() -> bool {
    true
}

const fn default_permit() -> AclAction {
    AclAction::Permit
}

/// Named security zone grouping one or more interfaces with a shared trust boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityZone {
    /// Canonical security zone name (e.g. `trust`, `untrust`, `dmz`).
    pub name: String,
    /// Canonical member interface names belonging to this zone.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub interfaces: BTreeSet<String>,
    /// Default action for traffic whose ingress and egress interfaces belong to this same zone.
    #[serde(default = "default_permit")]
    pub intra_zone_action: AclAction,
}

impl SecurityZone {
    /// Creates a new [`SecurityZone`] with default intra-zone [`AclAction::Permit`].
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            interfaces: BTreeSet::new(),
            intra_zone_action: AclAction::Permit,
        }
    }

    /// Adds a member interface name to this zone.
    #[must_use]
    pub fn with_interface(mut self, interface: impl Into<String>) -> Self {
        self.interfaces.insert(interface.into());
        self
    }

    /// Sets the intra-zone default action.
    #[must_use]
    pub const fn with_intra_zone_action(mut self, action: AclAction) -> Self {
        self.intra_zone_action = action;
        self
    }
}

/// Ordered zone-to-zone firewall policy rule.
///
/// Empty selector collections (`src_zones`, `dst_zones`, `src_prefixes`, `dst_prefixes`,
/// `ip_protocols`, `dst_ports`, `applications`) act as wildcards matching any value
/// for that dimension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[expect(clippy::struct_excessive_bools)]
pub struct ZonePolicyRule {
    /// Policy rule identifier or name.
    pub name: String,
    /// Source security zones matched by this rule (empty or `"any"` matches any source zone).
    #[serde(default, skip_serializing_if = "SharedStrSet::is_empty")]
    pub src_zones: SharedStrSet,
    /// Destination security zones matched by this rule (empty or `"any"` matches any destination zone).
    #[serde(default, skip_serializing_if = "SharedStrSet::is_empty")]
    pub dst_zones: SharedStrSet,
    /// Source IP prefixes matched by this rule (empty matches any source IP).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub src_prefixes: Vec<IpPrefix>,
    /// Destination IP prefixes matched by this rule (empty matches any destination IP).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dst_prefixes: Vec<IpPrefix>,
    /// IP protocols matched by this rule (empty matches any protocol).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_protocols: Vec<IpProtocol>,
    /// Destination L4 port ranges matched by this rule (empty matches any destination port).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dst_ports: Vec<PortRange>,
    /// Named vendor service/application selectors (e.g. `HTTPS`, `junos-ssh`, `ALL`).
    #[serde(default, skip_serializing_if = "SharedStrSet::is_empty")]
    pub applications: SharedStrSet,
    /// Optional source network object-group names referenced by this rule.
    #[serde(default, skip_serializing_if = "SharedStrSet::is_empty")]
    pub src_object_groups: SharedStrSet,
    /// Optional destination network object-group names referenced by this rule.
    #[serde(default, skip_serializing_if = "SharedStrSet::is_empty")]
    pub dst_object_groups: SharedStrSet,
    /// Optional Internet Service Database (ISDB) / `SaaS` service names referenced
    /// by this rule (e.g. `FortiOS` `set internet-service-name "Microsoft-Office365"`).
    #[serde(default, skip_serializing_if = "SharedStrSet::is_empty")]
    pub internet_services: SharedStrSet,
    /// Optional L7 webfilter / URL-filter profile attached to this rule
    /// (e.g. `FortiOS` `set webfilter-profile "corporate-web"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webfilter_profile: Option<String>,
    /// Whether the source address selector (`src_prefixes` / `src_object_groups`) is negated
    /// (e.g. `FortiOS` `set srcaddr-negate enable`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub negate_src_addresses: bool,
    /// Whether the destination address selector (`dst_prefixes` / `dst_object_groups`) is negated
    /// (e.g. `FortiOS` `set dstaddr-negate enable`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub negate_dst_addresses: bool,
    /// Whether the service/application selector (`ip_protocols`, `dst_ports`, `applications`)
    /// is negated (e.g. `FortiOS` `set service-negate enable`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub negate_services: bool,
    /// Permit or deny decision when this rule matches.
    pub action: AclAction,
    /// Administrative status (`true` = enabled, `false` = disabled e.g. `set status disable`).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Whether a forward permit creates a stateful firewall session entry.
    #[serde(default = "default_true")]
    pub stateful: bool,
    /// Whether matches on this rule are logged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub log: bool,
    /// Ordered IPv4 ACL names attached to this rule (e.g. IOS ZBFW `match access-group [name] <acl>`, #1260).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_ipv4_acls: Vec<String>,
    /// Ordered IPv6 ACL names attached to this rule (`match ipv6 access-group <acl>`, #1260).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub match_ipv6_acls: Vec<String>,
    /// When `true` (`class-map type inspect match-all`), requires both protocol/application
    /// selectors AND attached ACL selectors to permit the packet (#1260).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub match_all_selectors: bool,
}

impl ZonePolicyRule {
    /// Creates a new stateful [`ZonePolicyRule`] with the given name and action.
    pub fn new(name: impl Into<String>, action: AclAction) -> Self {
        Self {
            name: name.into(),
            src_zones: SharedStrSet::new(),
            dst_zones: SharedStrSet::new(),
            src_prefixes: Vec::new(),
            dst_prefixes: Vec::new(),
            ip_protocols: Vec::new(),
            dst_ports: Vec::new(),
            applications: SharedStrSet::new(),
            src_object_groups: SharedStrSet::new(),
            dst_object_groups: SharedStrSet::new(),
            internet_services: SharedStrSet::new(),
            webfilter_profile: None,
            negate_src_addresses: false,
            negate_dst_addresses: false,
            negate_services: false,
            action,
            enabled: true,
            stateful: true,
            log: false,
            match_ipv4_acls: Vec::new(),
            match_ipv6_acls: Vec::new(),
            match_all_selectors: false,
        }
    }

    /// Adds a source zone selector.
    #[must_use]
    pub fn with_src_zone(mut self, zone: impl Into<String>) -> Self {
        self.src_zones.insert(zone.into());
        self
    }

    /// Adds a destination zone selector.
    #[must_use]
    pub fn with_dst_zone(mut self, zone: impl Into<String>) -> Self {
        self.dst_zones.insert(zone.into());
        self
    }

    /// Adds a source IP prefix selector.
    #[must_use]
    pub fn with_src_prefix(mut self, prefix: IpPrefix) -> Self {
        self.src_prefixes.push(prefix);
        self
    }

    /// Adds a destination IP prefix selector.
    #[must_use]
    pub fn with_dst_prefix(mut self, prefix: IpPrefix) -> Self {
        self.dst_prefixes.push(prefix);
        self
    }

    /// Adds an IP protocol selector.
    #[must_use]
    pub fn with_ip_protocol(mut self, protocol: IpProtocol) -> Self {
        self.ip_protocols.push(protocol);
        self
    }

    /// Adds a destination port range selector.
    #[must_use]
    pub fn with_dst_port(mut self, port: PortRange) -> Self {
        self.dst_ports.push(port);
        self
    }

    /// Adds a named application/service selector.
    #[must_use]
    pub fn with_application(mut self, app: impl Into<String>) -> Self {
        self.applications.insert(app.into());
        self
    }

    /// Adds a source network object-group reference.
    #[must_use]
    pub fn with_src_object_group(mut self, group: impl Into<String>) -> Self {
        self.src_object_groups.insert(group.into());
        self
    }

    /// Adds a destination network object-group reference.
    #[must_use]
    pub fn with_dst_object_group(mut self, group: impl Into<String>) -> Self {
        self.dst_object_groups.insert(group.into());
        self
    }

    /// Adds an Internet Service Database (ISDB) selector.
    #[must_use]
    pub fn with_internet_service(mut self, service: impl Into<String>) -> Self {
        self.internet_services.insert(service.into());
        self
    }

    /// Attaches an L7 webfilter / URL-filter profile name to this rule.
    #[must_use]
    pub fn with_webfilter_profile(mut self, profile: impl Into<String>) -> Self {
        self.webfilter_profile = Some(profile.into());
        self
    }

    /// Sets whether the source address selector is negated (`srcaddr-negate`).
    #[must_use]
    pub const fn with_negate_src_addresses(mut self, negate: bool) -> Self {
        self.negate_src_addresses = negate;
        self
    }

    /// Sets whether the destination address selector is negated (`dstaddr-negate`).
    #[must_use]
    pub const fn with_negate_dst_addresses(mut self, negate: bool) -> Self {
        self.negate_dst_addresses = negate;
        self
    }

    /// Sets whether the service/application selector is negated (`service-negate`).
    #[must_use]
    pub const fn with_negate_services(mut self, negate: bool) -> Self {
        self.negate_services = negate;
        self
    }

    /// Sets the administrative enabled status of this rule.
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Sets whether this rule installs stateful return-flow sessions on permit.
    #[must_use]
    pub const fn with_stateful(mut self, stateful: bool) -> Self {
        self.stateful = stateful;
        self
    }

    /// Sets whether rule matches are logged.
    #[must_use]
    pub const fn with_log(mut self, log: bool) -> Self {
        self.log = log;
        self
    }

    /// Attaches an IPv4 ACL name (`match access-group [name] <acl>`) to this rule (#1260).
    #[must_use]
    pub fn with_match_ipv4_acl(mut self, acl: impl Into<String>) -> Self {
        self.match_ipv4_acls.push(acl.into());
        self
    }

    /// Attaches an IPv6 ACL name (`match ipv6 access-group <acl>`) to this rule (#1260).
    #[must_use]
    pub fn with_match_ipv6_acl(mut self, acl: impl Into<String>) -> Self {
        self.match_ipv6_acls.push(acl.into());
        self
    }

    /// Sets `match-all` vs `match-any` selector conjunction on this rule (#1260).
    #[must_use]
    pub const fn with_match_all_selectors(mut self, match_all: bool) -> Self {
        self.match_all_selectors = match_all;
        self
    }

    /// Returns `true` if this rule applies to traffic transitioning from `src_zone` to `dst_zone`.
    pub fn matches_zones(&self, src_zone: &str, dst_zone: &str) -> bool {
        let src_ok = self.src_zones.is_empty()
            || self
                .src_zones
                .iter()
                .any(|z| z == src_zone || z.eq_ignore_ascii_case("any"));
        let dst_ok = self.dst_zones.is_empty()
            || self
                .dst_zones
                .iter()
                .any(|z| z == dst_zone || z.eq_ignore_ascii_case("any"));
        src_ok && dst_ok
    }
}

/// Named group of firewall application/service identifiers (e.g. PAN-OS
/// `application-group`, `FortiOS` `firewall service group` / `application-list`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplicationGroup {
    /// Canonical application group name.
    pub name: String,
    /// Member application names or nested [`ApplicationGroup`] names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<String>,
}

impl ApplicationGroup {
    /// Creates an empty [`ApplicationGroup`] with the given name.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            members: Vec::new(),
        }
    }
}

/// URL match pattern kind for an L7 [`WebfilterUrlEntry`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum WebfilterUrlMatchType {
    /// Substring / prefix host-or-URL match (e.g. `FortiOS` `set type simple`).
    #[default]
    Simple,
    /// Glob wildcard match with `*` and `?` (e.g. `FortiOS` `set type wildcard`).
    Wildcard,
    /// Regular expression match (e.g. `FortiOS` `set type regex`).
    Regex,
}

/// Action taken when an L7 [`WebfilterUrlEntry`] matches a flow's URL/host.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum WebfilterUrlAction {
    /// Permit the request.
    Allow,
    /// Block / deny the request.
    #[default]
    Block,
    /// Exempt the request from further inspection and permit it.
    Exempt,
    /// Log and permit the request.
    Monitor,
}

/// Single L7 URL filter rule inside a [`WebfilterProfile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebfilterUrlEntry {
    /// URL or hostname pattern (e.g. `*.bad.example.com`, `example.com/admin`).
    pub url: String,
    /// Pattern matching mode.
    #[serde(default)]
    pub match_type: WebfilterUrlMatchType,
    /// Action when matched.
    #[serde(default)]
    pub action: WebfilterUrlAction,
    /// Whether this entry is administratively enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl WebfilterUrlEntry {
    /// Creates an enabled [`WebfilterUrlEntry`].
    pub fn new(
        url: impl Into<String>,
        match_type: WebfilterUrlMatchType,
        action: WebfilterUrlAction,
    ) -> Self {
        Self {
            url: url.into(),
            match_type,
            action,
            enabled: true,
        }
    }

    /// Evaluates whether this URL entry matches an L7 `host` and/or `url`.
    #[must_use]
    pub fn matches_l7(&self, host: Option<&str>, url: Option<&str>) -> bool {
        if !self.enabled || self.url.is_empty() {
            return false;
        }
        let pattern = self.url.trim().to_ascii_lowercase();
        let candidates: Vec<String> = [url, host]
            .into_iter()
            .flatten()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if candidates.is_empty() {
            return false;
        }
        match self.match_type {
            WebfilterUrlMatchType::Simple => candidates
                .iter()
                .any(|cand| cand == &pattern || cand.contains(&pattern)),
            WebfilterUrlMatchType::Wildcard => {
                candidates.iter().any(|cand| wildcard_match(&pattern, cand))
            }
            WebfilterUrlMatchType::Regex => regex::Regex::new(&self.url).is_ok_and(|re| {
                [url, host]
                    .into_iter()
                    .flatten()
                    .any(|cand| re.is_match(cand))
            }),
        }
    }
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![vec![false; t.len() + 1]; p.len() + 1];
    dp[0][0] = true;
    for i in 1..=p.len() {
        if p[i - 1] == '*' {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=p.len() {
        for j in 1..=t.len() {
            if p[i - 1] == '*' {
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            } else if p[i - 1] == '?' || p[i - 1] == t[j - 1] {
                dp[i][j] = dp[i - 1][j - 1];
            }
        }
    }
    dp[p.len()][t.len()]
}

/// Named L7 webfilter / URL-filter profile (e.g. `FortiOS` `config webfilter profile`
/// linked to `config webfilter urlfilter`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebfilterProfile {
    /// Canonical profile name (e.g. `"corporate-web"`).
    pub name: String,
    /// Optional vendor table ID (e.g. `FortiOS` `urlfilter-table` ID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_filter_id: Option<u32>,
    /// Ordered URL filter entries evaluated top-down.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<WebfilterUrlEntry>,
}

impl WebfilterProfile {
    /// Creates an empty [`WebfilterProfile`] with the given name.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            url_filter_id: None,
            entries: Vec::new(),
        }
    }

    /// Appends a [`WebfilterUrlEntry`] to this profile.
    #[must_use]
    pub fn with_entry(mut self, entry: WebfilterUrlEntry) -> Self {
        self.entries.push(entry);
        self
    }

    /// Evaluates ordered URL entries against `(host, url)` and returns the first
    /// matching [`WebfilterUrlAction`], if any.
    #[must_use]
    pub fn evaluate_l7(&self, host: Option<&str>, url: Option<&str>) -> Option<WebfilterUrlAction> {
        self.entries
            .iter()
            .find(|entry| entry.matches_l7(host, url))
            .map(|entry| entry.action)
    }
}

/// Device-level stateful firewall session tracking configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FirewallSessionConfig {
    /// Whether stateful firewall session creation is enabled on this device.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Whether established sessions automatically permit matching return flows.
    #[serde(default = "default_true")]
    pub match_return_flows: bool,
    /// Whether zone security rules match pre-NAT source/destination IP addresses
    /// while using post-NAT egress zones (e.g. Palo Alto PAN-OS packet walk).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pre_nat_zone_policy: bool,
}

impl Default for FirewallSessionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            match_return_flows: true,
            pre_nat_zone_policy: false,
        }
    }
}

impl FirewallSessionConfig {
    /// Returns `true` when this configuration matches [`Self::default`].
    pub const fn is_default(&self) -> bool {
        self.enabled && self.match_return_flows && !self.pre_nat_zone_policy
    }
}

/// Cisco IOS / IOS-XE Context-Based Access Control (`ip inspect name <NAME> <proto>`)
/// stateful inspection rule-set (#1296).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbacInspectGroup {
    /// Canonical inspection rule-set name (`ip inspect name <name> <proto>`).
    pub name: String,
    /// Lowercase protocol/application names inspected by this group (`tcp`, `udp`, `icmp`, `http`, `https`, etc.).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub protocols: BTreeSet<String>,
}

impl CbacInspectGroup {
    /// Creates an empty [`CbacInspectGroup`] with the given name.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            protocols: BTreeSet::new(),
        }
    }

    /// Inserts an inspected protocol/application token into this group.
    #[must_use]
    pub fn with_protocol(mut self, proto: impl Into<String>) -> Self {
        self.protocols.insert(proto.into().to_ascii_lowercase());
        self
    }

    /// Evaluates whether a packet (`ip_protocol`, `src_port`, `dst_port`) matches
    /// at least one protocol/application configured in this CBAC inspection group.
    #[must_use]
    pub fn matches_packet(&self, ip_protocol: u8, src_port: u16, dst_port: u16) -> bool {
        self.protocols.iter().any(|proto| match proto.as_str() {
            "ip" | "any" => true,
            "tcp" => ip_protocol == 6,
            "udp" => ip_protocol == 17,
            "icmp" => ip_protocol == 1 || ip_protocol == 58,
            other => resolve_firewall_application(other).is_some_and(|(p, range)| {
                p.to_number().is_none_or(|n| n == ip_protocol)
                    && range.is_none_or(|r| r.contains(dst_port) || r.contains(src_port))
            }),
        })
    }
}

/// Junos stateless firewall filter `from interface` / `from interface-group` match
/// conditions for an ACL term (#6186).
///
/// Empty `interfaces` and `interface_groups` selectors act as wildcards for their
/// respective dimension. Interface patterns support exact names and Junos `*` / `?`
/// glob wildcards (e.g. `ge-0/0/*`, `xe-*`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FilterInterfaceMatch {
    /// Exact interface names or glob patterns (`from interface <name-or-pattern>`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub interfaces: BTreeSet<String>,
    /// Included Junos `family inet filter group` numeric IDs (`from interface-group <0..255>`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub interface_groups: BTreeSet<u8>,
    /// Excluded Junos `family inet filter group` numeric IDs (`from interface-group-except <0..255>`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub interface_group_except: BTreeSet<u8>,
    /// Included named or numeric `filter group` tokens (`from interface-group <group>`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub named_interface_groups: BTreeSet<String>,
    /// Excluded named or numeric `filter group` tokens (`from interface-group-except <group>`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub named_interface_group_except: BTreeSet<String>,
}

impl FilterInterfaceMatch {
    /// Creates an empty (unconstrained) [`FilterInterfaceMatch`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an interface name or glob pattern (`from interface <pattern>`).
    #[must_use]
    pub fn with_interface(mut self, iface: impl Into<String>) -> Self {
        self.interfaces.insert(iface.into());
        self
    }

    /// Adds an interface-group ID (`from interface-group <id>`).
    #[must_use]
    pub fn with_interface_group(mut self, group_id: u8) -> Self {
        self.interface_groups.insert(group_id);
        self
    }

    /// Adds an excluded interface-group ID (`from interface-group-except <id>`).
    #[must_use]
    pub fn with_interface_group_except(mut self, group_id: u8) -> Self {
        self.interface_group_except.insert(group_id);
        self
    }

    /// Adds a named or numeric interface-group token (`from interface-group <token>`).
    #[must_use]
    pub fn with_group_token(mut self, token: impl Into<String>) -> Self {
        let s = token.into();
        if let Ok(id) = s.parse::<u8>() {
            self.interface_groups.insert(id);
        } else {
            self.named_interface_groups.insert(s);
        }
        self
    }

    /// Adds an excluded named or numeric interface-group token (`from interface-group-except <token>`).
    #[must_use]
    pub fn with_group_except_token(mut self, token: impl Into<String>) -> Self {
        let s = token.into();
        if let Ok(id) = s.parse::<u8>() {
            self.interface_group_except.insert(id);
        } else {
            self.named_interface_group_except.insert(s);
        }
        self
    }

    /// Returns `true` if this selector has no interface or interface-group constraints.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.interfaces.is_empty()
            && self.interface_groups.is_empty()
            && self.interface_group_except.is_empty()
            && self.named_interface_groups.is_empty()
            && self.named_interface_group_except.is_empty()
    }

    /// Evaluates whether `iface` (belonging to `iface_groups`, if any) satisfies this
    /// Junos `from interface` / `from interface-group` selector.
    #[must_use]
    pub fn matches(&self, iface: &str, iface_groups: Option<&BTreeSet<u8>>) -> bool {
        self.matches_with_filter_group(iface, None, iface_groups)
    }

    /// Evaluates whether `iface` (with optional `NeutralInterface.filter_group` and/or
    /// explicit `iface_groups` numeric set) satisfies this selector (#6186).
    #[must_use]
    pub fn matches_with_filter_group(
        &self,
        iface: &str,
        filter_group: Option<&str>,
        iface_groups: Option<&BTreeSet<u8>>,
    ) -> bool {
        if !self.interfaces.is_empty() {
            let iface_lower = iface.to_ascii_lowercase();
            let iface_ok = self.interfaces.iter().any(|pat| {
                let pat_lower = pat.to_ascii_lowercase();
                if pat_lower.contains('*') || pat_lower.contains('?') {
                    wildcard_match(&pat_lower, &iface_lower)
                } else {
                    pat_lower == iface_lower
                }
            });
            if !iface_ok {
                return false;
            }
        }

        let parsed_fg_u8 = filter_group.and_then(|fg| fg.parse::<u8>().ok());
        if !self.interface_groups.is_empty() || !self.named_interface_groups.is_empty() {
            let num_ok = iface_groups
                .is_some_and(|groups| groups.iter().any(|g| self.interface_groups.contains(g)))
                || parsed_fg_u8.is_some_and(|g| self.interface_groups.contains(&g));
            let name_ok = filter_group.is_some_and(|fg| {
                self.named_interface_groups
                    .iter()
                    .any(|cand| cand.eq_ignore_ascii_case(fg))
            }) || iface_groups.is_some_and(|groups| {
                groups
                    .iter()
                    .any(|g| self.named_interface_groups.contains(&g.to_string()))
            });
            if !num_ok && !name_ok {
                return false;
            }
        }

        if !self.interface_group_except.is_empty() || !self.named_interface_group_except.is_empty()
        {
            let num_excl = iface_groups.is_some_and(|groups| {
                groups
                    .iter()
                    .any(|g| self.interface_group_except.contains(g))
            }) || parsed_fg_u8
                .is_some_and(|g| self.interface_group_except.contains(&g));
            let name_excl = filter_group.is_some_and(|fg| {
                self.named_interface_group_except
                    .iter()
                    .any(|cand| cand.eq_ignore_ascii_case(fg))
            }) || iface_groups.is_some_and(|groups| {
                groups
                    .iter()
                    .any(|g| self.named_interface_group_except.contains(&g.to_string()))
            });
            if num_excl || name_excl {
                return false;
            }
        }
        true
    }
}

/// Device-scoped Junos interface-group memberships and per-filter-line
/// `from interface` / `from interface-group` selectors (#6186).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceFilterContext {
    /// Configured `family inet/inet6 filter group <id>` memberships keyed by interface name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub interface_groups: BTreeMap<String, BTreeSet<u8>>,
    /// Per-`(acl_name, line_index)` interface/interface-group match selectors.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub line_matches: BTreeMap<(String, usize), FilterInterfaceMatch>,
}

impl InterfaceFilterContext {
    /// Creates an empty [`InterfaceFilterContext`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Assigns `iface` to Junos filter interface-group `group_id`.
    #[must_use]
    pub fn with_interface_group(mut self, iface: impl Into<String>, group_id: u8) -> Self {
        self.interface_groups
            .entry(iface.into())
            .or_default()
            .insert(group_id);
        self
    }

    /// Attaches a [`FilterInterfaceMatch`] to `(acl_name, line_index)`.
    #[must_use]
    pub fn with_line_match(
        mut self,
        acl_name: impl Into<String>,
        line_index: usize,
        matcher: FilterInterfaceMatch,
    ) -> Self {
        self.line_matches
            .insert((acl_name.into(), line_index), matcher);
        self
    }

    /// Returns `true` if line `line_index` of `acl_name` matches packets on `iface`.
    ///
    /// Lines without an explicit entry in `line_matches` match any interface.
    #[must_use]
    pub fn line_matches_interface(&self, acl_name: &str, line_index: usize, iface: &str) -> bool {
        let Some(matcher) = self.line_matches.get(&(acl_name.to_string(), line_index)) else {
            return true;
        };
        matcher.matches(iface, self.interface_groups.get(iface))
    }
}

/// Resolves a well-known vendor service/application name (`FortiOS`, Junos SRX, Cisco IOS)
/// into its `(IpProtocol, Option<PortRange>)` matcher.
///
/// Wildcard tokens (`ALL`, `any`) return `Some((IpProtocol::Any, None))`.
/// Unknown application names return `None`.
pub fn resolve_firewall_application(app: &str) -> Option<(IpProtocol, Option<PortRange>)> {
    let norm = app.trim().to_ascii_lowercase();
    match norm.as_str() {
        "all" | "any" | "ip" => Some((IpProtocol::Any, None)),
        "tcp" => Some((IpProtocol::Tcp, None)),
        "udp" => Some((IpProtocol::Udp, None)),
        "icmp" | "ping" | "all_icmp" | "junos-icmp-all" | "junos-ping" => {
            Some((IpProtocol::Icmp, None))
        }
        "icmpv6" | "all_icmp6" | "junos-icmp6-all" => Some((IpProtocol::Icmpv6, None)),
        "http" | "www" | "junos-http" | "web-browsing" => {
            Some((IpProtocol::Tcp, Some(PortRange::single(80))))
        }
        "https" | "junos-https" | "ssl" => Some((IpProtocol::Tcp, Some(PortRange::single(443)))),
        "ssh" | "junos-ssh" => Some((IpProtocol::Tcp, Some(PortRange::single(22)))),
        "telnet" | "junos-telnet" => Some((IpProtocol::Tcp, Some(PortRange::single(23)))),
        "smtp" | "junos-smtp" => Some((IpProtocol::Tcp, Some(PortRange::single(25)))),
        "dns" | "junos-dns-udp" => Some((IpProtocol::Udp, Some(PortRange::single(53)))),
        "junos-dns-tcp" => Some((IpProtocol::Tcp, Some(PortRange::single(53)))),
        "ntp" | "junos-ntp" => Some((IpProtocol::Udp, Some(PortRange::single(123)))),
        "snmp" | "junos-snmp" => Some((IpProtocol::Udp, Some(PortRange::single(161)))),
        "bgp" | "junos-bgp" => Some((IpProtocol::Tcp, Some(PortRange::single(179)))),
        "syslog" | "junos-syslog" => Some((IpProtocol::Udp, Some(PortRange::single(514)))),
        "ftp" | "junos-ftp" => Some((IpProtocol::Tcp, Some(PortRange::single(21)))),
        "rdp" | "junos-rdp" => Some((IpProtocol::Tcp, Some(PortRange::single(3389)))),
        other => parse_l4_app_signature(other),
    }
}

fn parse_l4_app_signature(norm: &str) -> Option<(IpProtocol, Option<PortRange>)> {
    let (proto, port_str) = if let Some(rest) = norm.strip_prefix("tcp/") {
        (IpProtocol::Tcp, rest)
    } else {
        let rest = norm.strip_prefix("udp/")?;
        (IpProtocol::Udp, rest)
    };
    if let Some((start_s, end_s)) = port_str.split_once('-') {
        let start = start_s.parse::<u16>().ok()?;
        let end = end_s.parse::<u16>().ok()?;
        let range = PortRange::new(start, end).ok()?;
        Some((proto, Some(range)))
    } else {
        let port = port_str.parse::<u16>().ok()?;
        Some((proto, Some(PortRange::single(port))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::Ipv4Prefix;
    use std::net::Ipv4Addr;

    #[test]
    fn zone_and_policy_builders_and_serde_roundtrip() {
        let zone = SecurityZone::new("trust")
            .with_interface("GigabitEthernet0/0")
            .with_intra_zone_action(AclAction::Permit);
        assert_eq!(zone.name, "trust");
        assert!(zone.interfaces.contains("GigabitEthernet0/0"));
        assert_eq!(zone.intra_zone_action, AclAction::Permit);

        let pfx = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24).expect("prefix"));
        let dst = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24).expect("dst"));
        let rule = ZonePolicyRule::new("allow-web", AclAction::Permit)
            .with_src_zone("trust")
            .with_dst_zone("untrust")
            .with_src_prefix(pfx)
            .with_dst_prefix(dst)
            .with_ip_protocol(IpProtocol::Tcp)
            .with_dst_port(PortRange::single(443))
            .with_application("HTTPS")
            .with_stateful(true)
            .with_log(true);

        assert!(rule.matches_zones("trust", "untrust"));
        assert!(!rule.matches_zones("untrust", "trust"));

        let json = serde_json::to_string(&rule).expect("serialize");
        let back: ZonePolicyRule = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, rule);

        let cfg = FirewallSessionConfig::default();
        assert!(cfg.is_default());
        assert!(cfg.enabled);
        assert!(cfg.match_return_flows);
    }

    #[test]
    fn resolve_well_known_applications() {
        for (name, expected_proto, expected_port) in [
            ("ALL", IpProtocol::Any, None),
            ("tcp", IpProtocol::Tcp, None),
            ("udp", IpProtocol::Udp, None),
            ("PING", IpProtocol::Icmp, None),
            ("junos-icmp6-all", IpProtocol::Icmpv6, None),
            ("HTTP", IpProtocol::Tcp, Some(PortRange::single(80))),
            ("HTTPS", IpProtocol::Tcp, Some(PortRange::single(443))),
            ("junos-ssh", IpProtocol::Tcp, Some(PortRange::single(22))),
            ("telnet", IpProtocol::Tcp, Some(PortRange::single(23))),
            ("smtp", IpProtocol::Tcp, Some(PortRange::single(25))),
            ("DNS", IpProtocol::Udp, Some(PortRange::single(53))),
            (
                "junos-dns-tcp",
                IpProtocol::Tcp,
                Some(PortRange::single(53)),
            ),
            ("ntp", IpProtocol::Udp, Some(PortRange::single(123))),
            ("snmp", IpProtocol::Udp, Some(PortRange::single(161))),
            ("bgp", IpProtocol::Tcp, Some(PortRange::single(179))),
            ("syslog", IpProtocol::Udp, Some(PortRange::single(514))),
            ("ftp", IpProtocol::Tcp, Some(PortRange::single(21))),
            ("rdp", IpProtocol::Tcp, Some(PortRange::single(3389))),
        ] {
            assert_eq!(
                resolve_firewall_application(name),
                Some((expected_proto, expected_port)),
                "mismatch for application {name}"
            );
        }
        assert_eq!(resolve_firewall_application("custom-unknown-app"), None);
    }
}
