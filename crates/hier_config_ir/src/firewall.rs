//! Vendor-neutral Security Zone, Zone Policy Rule, and Stateful Firewall Session
//! configuration primitives.

use crate::catalog::{SharedStr, SharedStrSet};
use crate::primitives::{IpPrefix, IpProtocol, PortRange};
use crate::schema::AclAction;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, LazyLock, OnceLock, RwLock};

static EMPTY_SHARED_STR_SET: LazyLock<SharedStrSet> = LazyLock::new(SharedStrSet::new);

const fn default_true() -> bool {
    true
}

const fn default_permit() -> AclAction {
    AclAction::Permit
}

/// Named security zone grouping one or more interfaces with a shared trust boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityZone {
    /// Canonical security zone name (e.g. `trust`, `untrust`, `dmz`).
    #[serde(default)]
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

/// Cold/rare selector fields of a [`ZonePolicyRule`], heap-boxed (`8 B` when absent)
/// so the 90%+ of enterprise firewall rules that match only zones, object groups, and
/// named applications pay `<= 128 B` total.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZonePolicyRuleExtras {
    /// Source IP prefixes matched by this rule (empty matches any source IP).
    pub src_prefixes: Vec<IpPrefix>,
    /// Destination IP prefixes matched by this rule (empty matches any destination IP).
    pub dst_prefixes: Vec<IpPrefix>,
    /// IP protocols matched by this rule (empty matches any protocol).
    pub ip_protocols: Vec<IpProtocol>,
    /// Destination L4 port ranges matched by this rule (empty matches any destination port).
    pub dst_ports: Vec<PortRange>,
    /// Optional Internet Service Database (ISDB) / `SaaS` service names referenced
    /// by this rule (e.g. `FortiOS` `set internet-service-name "Microsoft-Office365"`).
    pub internet_services: SharedStrSet,
    /// Optional L7 webfilter / URL-filter profile attached to this rule
    /// (e.g. `FortiOS` `set webfilter-profile "corporate-web"`).
    pub webfilter_profile: Option<SharedStr>,
    /// Ordered IPv4 ACL names attached to this rule (e.g. IOS ZBFW `match access-group [name] <acl>`, #1260).
    pub match_ipv4_acls: Vec<String>,
    /// Ordered IPv6 ACL names attached to this rule (`match ipv6 access-group <acl>`, #1260).
    pub match_ipv6_acls: Vec<String>,
}

impl ZonePolicyRuleExtras {
    /// Returns `true` when all cold selector fields are empty/unset.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.src_prefixes.is_empty()
            && self.dst_prefixes.is_empty()
            && self.ip_protocols.is_empty()
            && self.dst_ports.is_empty()
            && self.internet_services.is_empty()
            && self.webfilter_profile.is_none()
            && self.match_ipv4_acls.is_empty()
            && self.match_ipv6_acls.is_empty()
    }

    /// Shrinks internal vector and string capacities to fit.
    pub fn shrink_to_fit(&mut self) {
        self.src_prefixes.shrink_to_fit();
        self.dst_prefixes.shrink_to_fit();
        self.ip_protocols.shrink_to_fit();
        self.dst_ports.shrink_to_fit();
        self.match_ipv4_acls.shrink_to_fit();
        for acl in &mut self.match_ipv4_acls {
            acl.shrink_to_fit();
        }
        self.match_ipv6_acls.shrink_to_fit();
        for acl in &mut self.match_ipv6_acls {
            acl.shrink_to_fit();
        }
    }
}

/// Ordered zone-to-zone firewall policy rule (`<= 112 B` inline stack footprint).
///
/// Empty selector collections (`src_zones`, `dst_zones`, `src_prefixes`, `dst_prefixes`,
/// `ip_protocols`, `dst_ports`, `applications`) act as wildcards matching any value
/// for that dimension.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(clippy::struct_excessive_bools)]
pub struct ZonePolicyRule {
    /// Policy rule identifier or name (intern-friendly `SharedStr`).
    pub name: SharedStr,
    /// Source security zones matched by this rule (empty or `"any"` matches any source zone).
    pub src_zones: SharedStrSet,
    /// Destination security zones matched by this rule (empty or `"any"` matches any destination zone).
    pub dst_zones: SharedStrSet,
    /// Named vendor service/application selectors (e.g. `HTTPS`, `junos-ssh`, `ALL`).
    pub applications: SharedStrSet,
    /// Optional source network object-group names referenced by this rule.
    pub src_object_groups: SharedStrSet,
    /// Optional destination network object-group names referenced by this rule.
    pub dst_object_groups: SharedStrSet,
    /// Cold-boxed rare selectors (`src_prefixes`, `dst_prefixes`, `ip_protocols`, `dst_ports`,
    /// `internet_services`, `webfilter_profile`, `match_ipv4_acls`, `match_ipv6_acls`).
    pub extras: Option<Box<ZonePolicyRuleExtras>>,
    /// Whether the source address selector (`src_prefixes` / `src_object_groups`) is negated
    /// (e.g. `FortiOS` `set srcaddr-negate enable`).
    pub negate_src_addresses: bool,
    /// Whether the destination address selector (`dst_prefixes` / `dst_object_groups`) is negated
    /// (e.g. `FortiOS` `set dstaddr-negate enable`).
    pub negate_dst_addresses: bool,
    /// Whether the service/application selector (`ip_protocols`, `dst_ports`, `applications`)
    /// is negated (e.g. `FortiOS` `set service-negate enable`).
    pub negate_services: bool,
    /// Permit or deny decision when this rule matches.
    pub action: AclAction,
    /// Administrative status (`true` = enabled, `false` = disabled e.g. `set status disable`).
    pub enabled: bool,
    /// Whether a forward permit creates a stateful firewall session entry.
    pub stateful: bool,
    /// Whether matches on this rule are logged.
    pub log: bool,
    /// When `true` (`class-map type inspect match-all`), requires both protocol/application
    /// selectors AND attached ACL selectors to permit the packet (#1260).
    pub match_all_selectors: bool,
}

#[derive(Deserialize)]
#[expect(clippy::struct_excessive_bools)]
#[serde(deny_unknown_fields)]
struct ZonePolicyRuleWire {
    /// Policy rule identifier or name.
    name: SharedStr,
    /// Source security zones matched by this rule (empty or `"any"` matches any source zone).
    #[serde(default)]
    src_zones: SharedStrSet,
    /// Destination security zones matched by this rule (empty or `"any"` matches any destination zone).
    #[serde(default)]
    dst_zones: SharedStrSet,
    /// Source IP prefixes matched by this rule (empty matches any source IP).
    #[serde(default)]
    src_prefixes: Vec<IpPrefix>,
    /// Destination IP prefixes matched by this rule (empty matches any destination IP).
    #[serde(default)]
    dst_prefixes: Vec<IpPrefix>,
    /// IP protocols matched by this rule (empty matches any protocol).
    #[serde(default)]
    ip_protocols: Vec<IpProtocol>,
    /// Destination L4 port ranges matched by this rule (empty matches any destination port).
    #[serde(default)]
    dst_ports: Vec<PortRange>,
    /// Named vendor service/application selectors (e.g. `HTTPS`, `junos-ssh`, `ALL`).
    #[serde(default)]
    applications: SharedStrSet,
    /// Optional source network object-group names referenced by this rule.
    #[serde(default)]
    src_object_groups: SharedStrSet,
    /// Optional destination network object-group names referenced by this rule.
    #[serde(default)]
    dst_object_groups: SharedStrSet,
    /// Optional Internet Service Database (ISDB) / `SaaS` service names referenced
    /// by this rule (e.g. `FortiOS` `set internet-service-name "Microsoft-Office365"`).
    #[serde(default)]
    internet_services: SharedStrSet,
    /// Optional L7 webfilter / URL-filter profile attached to this rule
    /// (e.g. `FortiOS` `set webfilter-profile "corporate-web"`).
    #[serde(default)]
    webfilter_profile: Option<SharedStr>,
    /// Whether the source address selector (`src_prefixes` / `src_object_groups`) is negated
    /// (e.g. `FortiOS` `set srcaddr-negate enable`).
    #[serde(default)]
    negate_src_addresses: bool,
    /// Whether the destination address selector (`dst_prefixes` / `dst_object_groups`) is negated
    /// (e.g. `FortiOS` `set dstaddr-negate enable`).
    #[serde(default)]
    negate_dst_addresses: bool,
    /// Whether the service/application selector (`ip_protocols`, `dst_ports`, `applications`)
    /// is negated (e.g. `FortiOS` `set service-negate enable`).
    #[serde(default)]
    negate_services: bool,
    /// Permit or deny decision when this rule matches.
    action: AclAction,
    /// Administrative status (`true` = enabled, `false` = disabled e.g. `set status disable`).
    #[serde(default = "default_true")]
    enabled: bool,
    /// Whether a forward permit creates a stateful firewall session entry.
    #[serde(default = "default_true")]
    stateful: bool,
    /// Whether matches on this rule are logged.
    #[serde(default)]
    log: bool,
    /// Ordered IPv4 ACL names attached to this rule (e.g. IOS ZBFW `match access-group [name] <acl>`, #1260).
    #[serde(default)]
    match_ipv4_acls: Vec<String>,
    /// Ordered IPv6 ACL names attached to this rule (`match ipv6 access-group <acl>`, #1260).
    #[serde(default)]
    match_ipv6_acls: Vec<String>,
    /// When `true` (`class-map type inspect match-all`), requires both protocol/application
    /// selectors AND attached ACL selectors to permit the packet (#1260).
    #[serde(default)]
    match_all_selectors: bool,
}

impl Serialize for ZonePolicyRule {
    #[allow(clippy::cognitive_complexity)]
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut st = serializer.serialize_struct("ZonePolicyRule", 22)?;
        st.serialize_field("name", &self.name)?;
        if !self.src_zones.is_empty() {
            st.serialize_field("src_zones", &self.src_zones)?;
        }
        if !self.dst_zones.is_empty() {
            st.serialize_field("dst_zones", &self.dst_zones)?;
        }
        if let Some(ex) = self.extras.as_deref() {
            if !ex.src_prefixes.is_empty() {
                st.serialize_field("src_prefixes", &ex.src_prefixes)?;
            }
            if !ex.dst_prefixes.is_empty() {
                st.serialize_field("dst_prefixes", &ex.dst_prefixes)?;
            }
            if !ex.ip_protocols.is_empty() {
                st.serialize_field("ip_protocols", &ex.ip_protocols)?;
            }
            if !ex.dst_ports.is_empty() {
                st.serialize_field("dst_ports", &ex.dst_ports)?;
            }
        }
        if !self.applications.is_empty() {
            st.serialize_field("applications", &self.applications)?;
        }
        if !self.src_object_groups.is_empty() {
            st.serialize_field("src_object_groups", &self.src_object_groups)?;
        }
        if !self.dst_object_groups.is_empty() {
            st.serialize_field("dst_object_groups", &self.dst_object_groups)?;
        }
        if let Some(ex) = self.extras.as_deref() {
            if !ex.internet_services.is_empty() {
                st.serialize_field("internet_services", &ex.internet_services)?;
            }
            if let Some(wf) = &ex.webfilter_profile {
                st.serialize_field("webfilter_profile", wf)?;
            }
        }
        if self.negate_src_addresses {
            st.serialize_field("negate_src_addresses", &self.negate_src_addresses)?;
        }
        if self.negate_dst_addresses {
            st.serialize_field("negate_dst_addresses", &self.negate_dst_addresses)?;
        }
        if self.negate_services {
            st.serialize_field("negate_services", &self.negate_services)?;
        }
        st.serialize_field("action", &self.action)?;
        st.serialize_field("enabled", &self.enabled)?;
        st.serialize_field("stateful", &self.stateful)?;
        if self.log {
            st.serialize_field("log", &self.log)?;
        }
        if let Some(ex) = self.extras.as_deref() {
            if !ex.match_ipv4_acls.is_empty() {
                st.serialize_field("match_ipv4_acls", &ex.match_ipv4_acls)?;
            }
            if !ex.match_ipv6_acls.is_empty() {
                st.serialize_field("match_ipv6_acls", &ex.match_ipv6_acls)?;
            }
        }
        if self.match_all_selectors {
            st.serialize_field("match_all_selectors", &self.match_all_selectors)?;
        }
        st.end()
    }
}

impl<'de> Deserialize<'de> for ZonePolicyRule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = ZonePolicyRuleWire::deserialize(deserializer)?;
        let extras = ZonePolicyRuleExtras {
            src_prefixes: w.src_prefixes,
            dst_prefixes: w.dst_prefixes,
            ip_protocols: w.ip_protocols,
            dst_ports: w.dst_ports,
            internet_services: w.internet_services,
            webfilter_profile: w.webfilter_profile,
            match_ipv4_acls: w.match_ipv4_acls,
            match_ipv6_acls: w.match_ipv6_acls,
        };
        Ok(Self {
            name: w.name,
            src_zones: w.src_zones,
            dst_zones: w.dst_zones,
            applications: w.applications,
            src_object_groups: w.src_object_groups,
            dst_object_groups: w.dst_object_groups,
            extras: (!extras.is_empty()).then(|| Box::new(extras)),
            negate_src_addresses: w.negate_src_addresses,
            negate_dst_addresses: w.negate_dst_addresses,
            negate_services: w.negate_services,
            action: w.action,
            enabled: w.enabled,
            stateful: w.stateful,
            log: w.log,
            match_all_selectors: w.match_all_selectors,
        })
    }
}

impl ZonePolicyRule {
    /// Creates a new stateful [`ZonePolicyRule`] with the given name and action.
    pub fn new(name: impl Into<SharedStr>, action: AclAction) -> Self {
        Self {
            name: name.into(),
            src_zones: SharedStrSet::new(),
            dst_zones: SharedStrSet::new(),
            applications: SharedStrSet::new(),
            src_object_groups: SharedStrSet::new(),
            dst_object_groups: SharedStrSet::new(),
            extras: None,
            negate_src_addresses: false,
            negate_dst_addresses: false,
            negate_services: false,
            action,
            enabled: true,
            stateful: true,
            log: false,
            match_all_selectors: false,
        }
    }

    /// Returns a mutable reference to [`ZonePolicyRuleExtras`], allocating on demand.
    pub fn extras_mut(&mut self) -> &mut ZonePolicyRuleExtras {
        self.extras
            .get_or_insert_with(|| Box::new(ZonePolicyRuleExtras::default()))
    }

    /// Returns the source IP prefixes matched by this rule.
    #[must_use]
    pub fn src_prefixes(&self) -> &[IpPrefix] {
        self.extras
            .as_deref()
            .map_or(&[], |e| e.src_prefixes.as_slice())
    }

    /// Returns the destination IP prefixes matched by this rule.
    #[must_use]
    pub fn dst_prefixes(&self) -> &[IpPrefix] {
        self.extras
            .as_deref()
            .map_or(&[], |e| e.dst_prefixes.as_slice())
    }

    /// Returns the IP protocols matched by this rule.
    #[must_use]
    pub fn ip_protocols(&self) -> &[IpProtocol] {
        self.extras
            .as_deref()
            .map_or(&[], |e| e.ip_protocols.as_slice())
    }

    /// Returns the destination L4 port ranges matched by this rule.
    #[must_use]
    pub fn dst_ports(&self) -> &[PortRange] {
        self.extras
            .as_deref()
            .map_or(&[], |e| e.dst_ports.as_slice())
    }

    /// Returns the Internet Service Database (ISDB) selectors matched by this rule.
    #[must_use]
    pub fn internet_services(&self) -> &SharedStrSet {
        self.extras
            .as_deref()
            .map_or(&*EMPTY_SHARED_STR_SET, |e| &e.internet_services)
    }

    /// Returns the optional L7 webfilter / URL-filter profile name attached to this rule.
    #[must_use]
    pub fn webfilter_profile(&self) -> Option<&str> {
        self.extras
            .as_deref()
            .and_then(|e| e.webfilter_profile.as_deref())
    }

    /// Returns the ordered IPv4 ACL names attached to this rule.
    #[must_use]
    pub fn match_ipv4_acls(&self) -> &[String] {
        self.extras
            .as_deref()
            .map_or(&[], |e| e.match_ipv4_acls.as_slice())
    }

    /// Returns the ordered IPv6 ACL names attached to this rule.
    #[must_use]
    pub fn match_ipv6_acls(&self) -> &[String] {
        self.extras
            .as_deref()
            .map_or(&[], |e| e.match_ipv6_acls.as_slice())
    }

    /// Drops empty cold-boxed `extras` and shrinks internal vector capacities.
    pub fn shrink_to_fit(&mut self) {
        if let Some(ex) = &mut self.extras {
            if ex.is_empty() {
                self.extras = None;
            } else {
                ex.shrink_to_fit();
            }
        }
    }

    impl_ir_builders!(insert_str:
        /// Adds a source zone selector.
        with_src_zone => src_zones,
        /// Adds a destination zone selector.
        with_dst_zone => dst_zones,
        /// Adds a named application/service selector.
        with_application => applications,
        /// Adds a source network object-group reference.
        with_src_object_group => src_object_groups,
        /// Adds a destination network object-group reference.
        with_dst_object_group => dst_object_groups,
    );

    /// Adds an Internet Service Database (ISDB) selector.
    #[must_use]
    pub fn with_internet_service(mut self, service: impl Into<String>) -> Self {
        self.extras_mut().internet_services.insert(service);
        self
    }

    /// Adds a source IP prefix selector.
    #[must_use]
    pub fn with_src_prefix(mut self, prefix: IpPrefix) -> Self {
        self.extras_mut().src_prefixes.push(prefix);
        self
    }

    /// Adds a destination IP prefix selector.
    #[must_use]
    pub fn with_dst_prefix(mut self, prefix: IpPrefix) -> Self {
        self.extras_mut().dst_prefixes.push(prefix);
        self
    }

    /// Adds an IP protocol selector.
    #[must_use]
    pub fn with_ip_protocol(mut self, proto: IpProtocol) -> Self {
        self.extras_mut().ip_protocols.push(proto);
        self
    }

    /// Adds a destination port range selector.
    #[must_use]
    pub fn with_dst_port(mut self, port: PortRange) -> Self {
        self.extras_mut().dst_ports.push(port);
        self
    }

    /// Attaches an IPv4 ACL name (`match access-group [name] <acl>`) to this rule (#1260).
    #[must_use]
    pub fn with_match_ipv4_acl(mut self, acl: impl Into<String>) -> Self {
        self.extras_mut().match_ipv4_acls.push(acl.into());
        self
    }

    /// Attaches an IPv6 ACL name (`match ipv6 access-group <acl>`) to this rule (#1260).
    #[must_use]
    pub fn with_match_ipv6_acl(mut self, acl: impl Into<String>) -> Self {
        self.extras_mut().match_ipv6_acls.push(acl.into());
        self
    }

    impl_ir_builders!(set_bool:
        /// Sets whether the source address selector is negated (`srcaddr-negate`).
        with_negate_src_addresses => negate_src_addresses,
        /// Sets whether the destination address selector is negated (`dstaddr-negate`).
        with_negate_dst_addresses => negate_dst_addresses,
        /// Sets whether the service/application selector is negated (`service-negate`).
        with_negate_services => negate_services,
        /// Sets the administrative enabled status of this rule.
        with_enabled => enabled,
        /// Sets whether this rule installs stateful return-flow sessions on permit.
        with_stateful => stateful,
        /// Sets whether rule matches are logged.
        with_log => log,
        /// Sets `match-all` vs `match-any` selector conjunction on this rule (#1260).
        with_match_all_selectors => match_all_selectors,
    );

    /// Attaches an L7 webfilter / URL-filter profile name to this rule.
    #[must_use]
    pub fn with_webfilter_profile(mut self, profile: impl Into<SharedStr>) -> Self {
        self.extras_mut().webfilter_profile = Some(profile.into());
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
#[serde(deny_unknown_fields)]
pub struct ApplicationGroup {
    /// Canonical application group name.
    #[serde(default)]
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
#[serde(deny_unknown_fields)]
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
        let has_non_empty = [url, host]
            .into_iter()
            .flatten()
            .any(|s| !s.trim().is_empty());
        if !has_non_empty {
            return false;
        }
        if matches!(self.match_type, WebfilterUrlMatchType::Regex) {
            return cached_webfilter_regex(&self.url).is_some_and(|re| {
                [url, host]
                    .into_iter()
                    .flatten()
                    .any(|cand| re.is_match(cand))
            });
        }
        let pattern = self.url.trim().to_ascii_lowercase();
        let mut match_candidate = |raw: &str| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return false;
            }
            let cand = trimmed.to_ascii_lowercase();
            match self.match_type {
                WebfilterUrlMatchType::Simple => cand == pattern || cand.contains(&pattern),
                WebfilterUrlMatchType::Wildcard => wildcard_match(&pattern, &cand),
                WebfilterUrlMatchType::Regex => false,
            }
        };
        [url, host].into_iter().flatten().any(&mut match_candidate)
    }
}

const MAX_WEBFILTER_REGEX_CACHE_ENTRIES: usize = 4096;
const WEBFILTER_REGEX_SIZE_LIMIT_BYTES: usize = 256 * 1024;

static WEBFILTER_REGEX_CACHE: OnceLock<RwLock<HashMap<String, Option<Arc<regex::Regex>>>>> =
    OnceLock::new();

fn cached_webfilter_regex(pattern: &str) -> Option<Arc<regex::Regex>> {
    let cache = WEBFILTER_REGEX_CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    if let Ok(guard) = cache.read()
        && let Some(entry) = guard.get(pattern)
    {
        return entry.clone();
    }
    let compiled = regex::RegexBuilder::new(pattern)
        .size_limit(WEBFILTER_REGEX_SIZE_LIMIT_BYTES)
        .build()
        .ok()
        .map(Arc::new);
    if let Ok(mut guard) = cache.write() {
        if guard.len() >= MAX_WEBFILTER_REGEX_CACHE_ENTRIES {
            guard.clear();
        }
        guard.insert(pattern.to_owned(), compiled.clone());
    }
    compiled
}

/// Matches `text` against a `*` / `?` wildcard `pattern` in `O(|pattern| * |text|)`
/// worst-case time with zero heap allocations.
#[must_use]
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let mut pat_pos = 0;
    let mut txt_pos = 0;
    let mut star_pat_pos: Option<usize> = None;
    let mut match_txt_pos = 0;

    while txt_pos < text.len() {
        let pat_ch = pattern[pat_pos..].chars().next();
        let txt_ch = text[txt_pos..].chars().next();
        match (pat_ch, txt_ch) {
            (Some('*'), _) => {
                star_pat_pos = Some(pat_pos);
                pat_pos += 1;
                match_txt_pos = txt_pos;
            }
            (Some('?'), Some(tc)) => {
                pat_pos += 1;
                txt_pos += tc.len_utf8();
            }
            (Some(pc), Some(tc)) if pc == tc => {
                pat_pos += pc.len_utf8();
                txt_pos += tc.len_utf8();
            }
            _ => {
                if let Some(sp) = star_pat_pos {
                    let Some(tc) = text[match_txt_pos..].chars().next() else {
                        return false;
                    };
                    match_txt_pos += tc.len_utf8();
                    txt_pos = match_txt_pos;
                    pat_pos = sp + 1;
                } else {
                    return false;
                }
            }
        }
    }

    while pattern[pat_pos..].starts_with('*') {
        pat_pos += 1;
    }

    pat_pos == pattern.len()
}

/// Named L7 webfilter / URL-filter profile (e.g. `FortiOS` `config webfilter profile`
/// linked to `config webfilter urlfilter`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebfilterProfile {
    /// Canonical profile name (e.g. `"corporate-web"`).
    #[serde(default)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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

fn group_set_matches(
    num_set: &BTreeSet<u8>,
    named_set: &BTreeSet<String>,
    filter_group: Option<&str>,
    parsed_fg_u8: Option<u8>,
    iface_groups: Option<&BTreeSet<u8>>,
) -> bool {
    let num_hit = iface_groups.is_some_and(|groups| groups.iter().any(|g| num_set.contains(g)))
        || parsed_fg_u8.is_some_and(|g| num_set.contains(&g));
    let name_hit = filter_group
        .is_some_and(|fg| named_set.iter().any(|cand| cand.eq_ignore_ascii_case(fg)))
        || iface_groups
            .is_some_and(|groups| groups.iter().any(|g| named_set.contains(&g.to_string())));
    num_hit || name_hit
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
        if (!self.interface_groups.is_empty() || !self.named_interface_groups.is_empty())
            && !group_set_matches(
                &self.interface_groups,
                &self.named_interface_groups,
                filter_group,
                parsed_fg_u8,
                iface_groups,
            )
        {
            return false;
        }
        if (!self.interface_group_except.is_empty()
            || !self.named_interface_group_except.is_empty())
            && group_set_matches(
                &self.interface_group_except,
                &self.named_interface_group_except,
                filter_group,
                parsed_fg_u8,
                iface_groups,
            )
        {
            return false;
        }
        true
    }
}

/// Device-scoped Junos interface-group memberships and per-filter-line
/// `from interface` / `from interface-group` selectors (#6186).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

/// Resolved Internet Service Database (ISDB) / `SaaS` service endpoint tuple
/// supplied offline to a network snapshot or symbolic filter compiler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct IsdbServiceEndpoint {
    /// Resolved destination IPv4 or IPv6 CIDR prefix.
    pub prefix: IpPrefix,
    /// Matched IP protocol (defaults to [`IpProtocol::Any`]).
    #[serde(default)]
    pub protocol: IpProtocol,
    /// Optional matched destination L4 port range.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<PortRange>,
}

impl IsdbServiceEndpoint {
    /// Creates a new [`IsdbServiceEndpoint`].
    pub const fn new(prefix: IpPrefix, protocol: IpProtocol, dst_port: Option<PortRange>) -> Self {
        Self {
            prefix,
            protocol,
            dst_port,
        }
    }
}

/// Offline point-in-time FQDN and ISDB resolution table (keys normalized to lowercase ASCII).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeResolutions {
    /// Lowercase FQDN / wildcard-FQDN hostname -> resolved IPv4/IPv6 prefixes.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fqdn_resolutions: BTreeMap<String, Vec<IpPrefix>>,
    /// Lowercase ISDB service name -> resolved `(prefix, protocol, dst_port)` endpoints.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub isdb_resolutions: BTreeMap<String, Vec<IsdbServiceEndpoint>>,
}

impl RuntimeResolutions {
    /// Creates an empty [`RuntimeResolutions`] table.
    pub const fn new() -> Self {
        Self {
            fqdn_resolutions: BTreeMap::new(),
            isdb_resolutions: BTreeMap::new(),
        }
    }

    /// Returns `true` if no FQDN or ISDB resolutions are registered.
    pub fn is_empty(&self) -> bool {
        self.fqdn_resolutions.is_empty() && self.isdb_resolutions.is_empty()
    }

    fn insert_normalized<V>(map: &mut BTreeMap<String, V>, key: impl Into<String>, value: V) {
        let key = key.into().trim().to_ascii_lowercase();
        if !key.is_empty() {
            map.insert(key, value);
        }
    }

    fn resolve_normalized<'a, V>(map: &'a BTreeMap<String, Vec<V>>, key: &str) -> Option<&'a [V]> {
        map.get(&key.trim().to_ascii_lowercase()).map(Vec::as_slice)
    }

    /// Registers resolved IP prefixes for `fqdn` (case-insensitive).
    pub fn insert_fqdn(&mut self, fqdn: impl Into<String>, prefixes: Vec<IpPrefix>) {
        Self::insert_normalized(&mut self.fqdn_resolutions, fqdn, prefixes);
    }

    /// Registers resolved ISDB endpoints for `service` (case-insensitive).
    pub fn insert_isdb(&mut self, service: impl Into<String>, endpoints: Vec<IsdbServiceEndpoint>) {
        Self::insert_normalized(&mut self.isdb_resolutions, service, endpoints);
    }

    /// Looks up resolved IP prefixes for `fqdn` (case-insensitive).
    pub fn resolve_fqdn(&self, fqdn: &str) -> Option<&[IpPrefix]> {
        Self::resolve_normalized(&self.fqdn_resolutions, fqdn)
    }

    /// Looks up resolved ISDB endpoints for `service` (case-insensitive).
    pub fn resolve_isdb(&self, service: &str) -> Option<&[IsdbServiceEndpoint]> {
        Self::resolve_normalized(&self.isdb_resolutions, service)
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

    #[test]
    fn wildcard_match_zero_alloc_and_adversarial_non_dos() {
        assert!(wildcard_match("", ""));
        assert!(wildcard_match("*", ""));
        assert!(wildcard_match("***", ""));
        assert!(!wildcard_match("?", ""));
        assert!(!wildcard_match("", "a"));
        assert!(wildcard_match("*.example.com", "sub.example.com"));
        assert!(!wildcard_match("*.example.com", "example.org"));
        assert!(wildcard_match("a?c*f", "abczzzf"));
        assert!(wildcard_match("?é*", "aébc"));

        // Adversarial backtracking pattern: must finish in O(|P| * |T|) time.
        let pat = "*a*a*a*a*a*a*a*a*a*a*a*a*b";
        let txt = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaac";
        let start = std::time::Instant::now();
        assert!(!wildcard_match(pat, txt));
        assert!(
            start.elapsed() < std::time::Duration::from_millis(50),
            "wildcard_match took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn webfilter_regex_caching_and_malformed_patterns() {
        let valid = WebfilterUrlEntry::new(
            r"^https?://[a-z]+\.example\.com/admin",
            WebfilterUrlMatchType::Regex,
            WebfilterUrlAction::Block,
        );
        for _ in 0..10 {
            assert!(valid.matches_l7(None, Some("https://portal.example.com/admin/login")));
            assert!(!valid.matches_l7(None, Some("https://portal.example.org/home")));
        }

        let malformed = WebfilterUrlEntry::new(
            "[unclosed-group",
            WebfilterUrlMatchType::Regex,
            WebfilterUrlAction::Block,
        );
        assert!(!malformed.matches_l7(Some("example.com"), None));
        assert!(!malformed.matches_l7(Some("example.com"), None));

        // Oversized regex rejected by size_limit(256 KiB) without panicking.
        let oversized = WebfilterUrlEntry::new(
            "a{100000}",
            WebfilterUrlMatchType::Regex,
            WebfilterUrlAction::Block,
        );
        assert!(!oversized.matches_l7(Some("aaa"), None));
    }
}
