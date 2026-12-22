//! BGP route types and shared convergence path-attribute handles.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, OnceLock};

use hier_config_ir::{BgpOrigin, IpPrefix, RoutePolicyContext};
use rustc_hash::FxHashSet;
use serde::{Deserialize, Serialize};

use crate::route_arena::{ExtCommunityId, RouteArena, pack_community, unpack_community};

/// Default BGP local preference (RFC 4271).
pub const DEFAULT_BGP_LOCAL_PREFERENCE: u32 = 100;

/// Default BGP weight assigned to locally originated routes.
pub const LOCAL_BGP_WEIGHT: u32 = 32_768;

/// Active BGP route stored in a router's BGP Loc-RIB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BgpRoute {
    /// Canonical destination prefix.
    pub prefix: IpPrefix,
    /// BGP next-hop IP address.
    pub next_hop: IpAddr,
    /// `true` if learned from an eBGP peer, `false` if iBGP or locally originated.
    pub is_ebgp: bool,
    /// Cisco/EOS BGP weight (highest-priority tie-breaker; `32768` for locally originated).
    #[serde(default)]
    pub weight: u32,
    /// BGP local preference (higher is preferred).
    pub local_preference: u32,
    /// BGP AS path (most recent AS first).
    pub as_path: Vec<u32>,
    /// Intra-confederation member AS path (stripped on external export per RFC 5065).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub confed_as_path: Vec<u32>,
    /// BGP ORIGIN attribute (lower is preferred).
    pub origin: BgpOrigin,
    /// BGP Multi-Exit Discriminator (lower is preferred).
    pub med: u32,
    /// Attached BGP community values.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub communities: BTreeSet<String>,
    /// Optional administrative route tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<u32>,
    /// Advertising BGP router ID (tie-breaker).
    pub origin_router_id: Ipv4Addr,
    /// Peer IP address from which this route was received.
    pub peer_ip: IpAddr,
    /// `true` if originated locally on this router (not installed as a remote BGP route in RIB).
    pub locally_originated: bool,
    /// Optional BGP AGGREGATOR attribute (`#1238`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregator: Option<hier_config_ir::BgpAggregator>,
    /// Optional Junos primary route `color` attribute (`#10488`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<u32>,
    /// Optional Junos secondary route `color2` attribute (`#10488`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color2: Option<u32>,
}

/// Shared, deduplicated BGP path attributes used internally during convergence
/// so passing routes across routers and iterations avoids deep-cloning
/// `as_path`, `confed_as_path`, and packed `u64` `communities`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SharedBgpAttrs {
    pub as_path: Box<[u32]>,
    pub confed_as_path: Box<[u32]>,
    pub communities: Arc<[u64]>,
    pub ext_communities: Arc<[ExtCommunityId]>,
    /// Rare un-packable community strings produced by the fallback IR policy path
    /// that have not yet been interned into `RouteArena`.
    pub extra_ext_communities: Arc<[Box<str>]>,
    pub aggregator: Option<hier_config_ir::BgpAggregator>,
    pub color: Option<u32>,
    pub color2: Option<u32>,
}

impl SharedBgpAttrs {
    pub fn has_no_communities(&self) -> bool {
        self.communities.is_empty()
            && self.ext_communities.is_empty()
            && self.extra_ext_communities.is_empty()
    }

    pub fn reconstruct_communities(&self, route_arena: &RouteArena) -> BTreeSet<String> {
        if self.has_no_communities() {
            return BTreeSet::new();
        }
        let mut out = BTreeSet::new();
        for &p in self.communities.iter() {
            out.insert(unpack_community(p));
        }
        for &id in self.ext_communities.iter() {
            if let Some(s) = route_arena.path_attrs.get_ext_community(id) {
                out.insert(s.to_string());
            }
        }
        for s in self.extra_ext_communities.iter() {
            out.insert(s.to_string());
        }
        out
    }
}

/// Interned handle to [`SharedBgpAttrs`].
#[derive(Debug, Clone)]
pub struct SharedBgpAttrsHandle(pub Arc<SharedBgpAttrs>);

impl SharedBgpAttrsHandle {
    pub fn ptr_addr(&self) -> usize {
        Arc::as_ptr(&self.0) as usize
    }
}

impl std::hash::Hash for SharedBgpAttrsHandle {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl PartialEq for SharedBgpAttrsHandle {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) || *self.0 == *other.0
    }
}

impl Eq for SharedBgpAttrsHandle {}

impl std::ops::Deref for SharedBgpAttrsHandle {
    type Target = SharedBgpAttrs;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

fn empty_packed_communities() -> Arc<[u64]> {
    static EMPTY: OnceLock<Arc<[u64]>> = OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| Arc::from([])))
}

fn empty_ext_communities() -> Arc<[ExtCommunityId]> {
    static EMPTY: OnceLock<Arc<[ExtCommunityId]>> = OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| Arc::from([])))
}

fn empty_extra_ext_communities() -> Arc<[Box<str>]> {
    static EMPTY: OnceLock<Arc<[Box<str>]>> = OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| Arc::from([])))
}

pub fn empty_shared_bgp_attrs() -> SharedBgpAttrsHandle {
    static EMPTY: OnceLock<SharedBgpAttrsHandle> = OnceLock::new();
    EMPTY
        .get_or_init(|| {
            SharedBgpAttrsHandle(Arc::new(SharedBgpAttrs {
                as_path: Box::default(),
                confed_as_path: Box::default(),
                communities: empty_packed_communities(),
                ext_communities: empty_ext_communities(),
                extra_ext_communities: empty_extra_ext_communities(),
                aggregator: None,
                color: None,
                color2: None,
            }))
        })
        .clone()
}

/// Per-worker cache for deduplicating [`SharedBgpAttrsHandle`] during BGP convergence.
#[derive(Debug)]
pub struct BgpAttrCache {
    pub empty_attrs: SharedBgpAttrsHandle,
    pub empty_communities: Arc<[u64]>,
    pub empty_ext_communities: Arc<[ExtCommunityId]>,
    pub empty_extra_ext: Arc<[Box<str>]>,
    interned: FxHashSet<SharedBgpAttrsHandle>,
}

impl Default for BgpAttrCache {
    fn default() -> Self {
        Self::new()
    }
}

impl BgpAttrCache {
    pub fn new() -> Self {
        Self {
            empty_attrs: empty_shared_bgp_attrs(),
            empty_communities: empty_packed_communities(),
            empty_ext_communities: empty_ext_communities(),
            empty_extra_ext: empty_extra_ext_communities(),
            interned: FxHashSet::default(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn intern_packed(
        &mut self,
        as_path: Vec<u32>,
        confed_as_path: Vec<u32>,
        communities: Arc<[u64]>,
        ext_communities: Arc<[ExtCommunityId]>,
        extra_ext_communities: Arc<[Box<str>]>,
        aggregator: Option<hier_config_ir::BgpAggregator>,
        color: Option<u32>,
        color2: Option<u32>,
    ) -> SharedBgpAttrsHandle {
        let paths_empty = as_path.is_empty()
            && confed_as_path.is_empty()
            && communities.is_empty()
            && ext_communities.is_empty()
            && extra_ext_communities.is_empty();
        let extras_empty = aggregator.is_none() && color.is_none() && color2.is_none();
        if paths_empty && extras_empty {
            return self.empty_attrs.clone();
        }
        let comm = if communities.is_empty() {
            Arc::clone(&self.empty_communities)
        } else {
            communities
        };
        let ext = if ext_communities.is_empty() {
            Arc::clone(&self.empty_ext_communities)
        } else {
            ext_communities
        };
        let extra = if extra_ext_communities.is_empty() {
            Arc::clone(&self.empty_extra_ext)
        } else {
            extra_ext_communities
        };
        let handle = SharedBgpAttrsHandle(Arc::new(SharedBgpAttrs {
            as_path: as_path.into_boxed_slice(),
            confed_as_path: confed_as_path.into_boxed_slice(),
            communities: comm,
            ext_communities: ext,
            extra_ext_communities: extra,
            aggregator,
            color,
            color2,
        }));
        if let Some(existing) = self.interned.get(&handle) {
            return existing.clone();
        }
        self.interned.insert(handle.clone());
        handle
    }

    pub fn intern_owned_full(
        &mut self,
        as_path: Vec<u32>,
        confed_as_path: Vec<u32>,
        communities: BTreeSet<String>,
        aggregator: Option<hier_config_ir::BgpAggregator>,
        color: Option<u32>,
        color2: Option<u32>,
    ) -> SharedBgpAttrsHandle {
        if communities.is_empty() {
            return self.intern_packed(
                as_path,
                confed_as_path,
                Arc::clone(&self.empty_communities),
                Arc::clone(&self.empty_ext_communities),
                Arc::clone(&self.empty_extra_ext),
                aggregator,
                color,
                color2,
            );
        }
        let mut packed = Vec::with_capacity(communities.len());
        let mut extra = Vec::new();
        for c in communities {
            if let Some(p) = pack_community(&c) {
                packed.push(p);
            } else {
                extra.push(c.into_boxed_str());
            }
        }
        packed.sort_unstable();
        packed.dedup();
        extra.sort_unstable();
        extra.dedup();
        let comm_arc = if packed.is_empty() {
            Arc::clone(&self.empty_communities)
        } else {
            Arc::from(packed.into_boxed_slice())
        };
        let extra_arc = if extra.is_empty() {
            Arc::clone(&self.empty_extra_ext)
        } else {
            Arc::from(extra.into_boxed_slice())
        };
        self.intern_packed(
            as_path,
            confed_as_path,
            comm_arc,
            Arc::clone(&self.empty_ext_communities),
            extra_arc,
            aggregator,
            color,
            color2,
        )
    }
}

/// Compact internal BGP route representation used during control-plane convergence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConvBgpRoute {
    pub prefix: IpPrefix,
    pub next_hop: IpAddr,
    pub is_ebgp: bool,
    pub weight: u32,
    pub local_preference: u32,
    pub origin: BgpOrigin,
    pub med: u32,
    pub tag: Option<u32>,
    pub origin_router_id: Ipv4Addr,
    pub peer_ip: IpAddr,
    pub locally_originated: bool,
    pub attrs: SharedBgpAttrsHandle,
}

impl ConvBgpRoute {
    #[allow(clippy::too_many_arguments)]
    pub const fn local_plain(
        prefix: IpPrefix,
        router_id: Ipv4Addr,
        weight: u32,
        local_preference: u32,
        origin: BgpOrigin,
        med: u32,
        tag: Option<u32>,
        attrs: SharedBgpAttrsHandle,
    ) -> Self {
        let self_ip = IpAddr::V4(router_id);
        Self {
            prefix,
            next_hop: self_ip,
            is_ebgp: false,
            weight,
            local_preference,
            origin,
            med,
            tag,
            origin_router_id: router_id,
            peer_ip: self_ip,
            locally_originated: true,
            attrs,
        }
    }

    pub fn local_from_policy_ctx(
        prefix: IpPrefix,
        router_id: Ipv4Addr,
        default_weight: u32,
        default_origin: BgpOrigin,
        aggregator: Option<hier_config_ir::BgpAggregator>,
        ctx: RoutePolicyContext,
        attr_cache: &mut BgpAttrCache,
    ) -> Self {
        let self_ip = IpAddr::V4(router_id);
        let attrs = attr_cache.intern_owned_full(
            ctx.as_path,
            Vec::new(),
            ctx.communities,
            aggregator,
            ctx.color,
            ctx.color2,
        );
        Self {
            prefix,
            next_hop: ctx.next_hop.unwrap_or(self_ip),
            is_ebgp: false,
            weight: ctx.weight.unwrap_or(default_weight),
            local_preference: ctx.local_preference,
            origin: ctx.origin.unwrap_or(default_origin),
            med: ctx.metric,
            tag: ctx.tag,
            origin_router_id: router_id,
            peer_ip: self_ip,
            locally_originated: true,
            attrs,
        }
    }

    pub fn to_policy_ctx(
        &self,
        prefix: IpPrefix,
        next_hop: Option<IpAddr>,
        vrf: &str,
        conditions: &Arc<BTreeSet<String>>,
        route_arena: &RouteArena,
    ) -> RoutePolicyContext {
        RoutePolicyContext {
            prefix,
            local_preference: self.local_preference,
            metric: self.med,
            as_path: self.as_path().to_vec(),
            communities: self.attrs.reconstruct_communities(route_arena),
            next_hop,
            origin: Some(self.origin),
            tag: self.tag,
            color: self.attrs.color,
            color2: self.attrs.color2,
            satisfied_conditions: Arc::clone(conditions),
            source_vrf: Some(vrf.to_string()),
            next_hop_self: false,
            protocol: Some("bgp"),
            weight: None,
            source_protocol: Some(hier_config_ir::RouteSourceProtocol::Bgp),
            is_external_route: self.is_ebgp,
        }
    }

    pub fn as_path(&self) -> &[u32] {
        &self.attrs.as_path
    }

    pub fn confed_as_path(&self) -> &[u32] {
        &self.attrs.confed_as_path
    }

    pub fn to_bgp_route(&self, route_arena: &RouteArena) -> BgpRoute {
        BgpRoute {
            prefix: self.prefix,
            next_hop: self.next_hop,
            is_ebgp: self.is_ebgp,
            weight: self.weight,
            local_preference: self.local_preference,
            as_path: self.attrs.as_path.to_vec(),
            confed_as_path: self.attrs.confed_as_path.to_vec(),
            origin: self.origin,
            med: self.med,
            communities: self.attrs.reconstruct_communities(route_arena),
            tag: self.tag,
            origin_router_id: self.origin_router_id,
            peer_ip: self.peer_ip,
            locally_originated: self.locally_originated,
            aggregator: self.attrs.aggregator,
            color: self.attrs.color,
            color2: self.attrs.color2,
        }
    }
}
