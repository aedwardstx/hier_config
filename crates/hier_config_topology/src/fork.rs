//! Batfish-style `fork_snapshot` what-if specifications.
//!
//! A [`SnapshotFork`] describes a hypothetical change to a base
//! [`NetworkSnapshot`]: deactivated nodes, interfaces, or Layer 1 links, nodes
//! or interfaces restored from an earlier fork, and extra snapshot files merged
//! on top. The deactivation half is resolved into a [`ForkDeactivations`] set
//! that composes across chained forks, so a fork of a fork can restore what its
//! parent deactivated. File loading is left to the caller; [`merge_snapshots`]
//! merges an already-loaded addition into the base.

use crate::layer1::{Layer1Edge, Layer1Topology, canonicalize_interface_name};
use crate::snapshot::{NetworkSnapshot, NodeInterface};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;

/// Error raised when a [`SnapshotFork`] cannot be applied to a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotForkError(String);

impl SnapshotForkError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for SnapshotForkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SnapshotForkError {}

/// Declarative what-if change applied to a base snapshot (Batfish `fork_snapshot`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotFork {
    /// Devices removed from (or hosts disabled in) the fork.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub deactivate_nodes: BTreeSet<String>,
    /// Nodes deactivated by a parent fork that become active again.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub restore_nodes: BTreeSet<String>,
    /// Interfaces administratively shut down in the fork.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub deactivate_interfaces: BTreeSet<NodeInterface>,
    /// Interfaces deactivated by a parent fork that become active again.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub restore_interfaces: BTreeSet<NodeInterface>,
    /// Explicit Layer 1 links (either direction) removed from the fork.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub deactivate_links: BTreeSet<Layer1Edge>,
    /// Snapshot directory whose files are merged into the fork.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub add_files: Option<PathBuf>,
    /// Allows `add_files` devices and hosts to replace existing ones.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub overwrite: bool,
}

impl SnapshotFork {
    /// Returns this fork's deactivations, ignoring any restore lists.
    ///
    /// Use [`ForkDeactivations::compose`] to apply restores against a parent fork.
    #[must_use]
    pub fn deactivations(&self) -> ForkDeactivations {
        ForkDeactivations {
            nodes: self.deactivate_nodes.clone(),
            interfaces: self.deactivate_interfaces.clone(),
            links: self.deactivate_links.clone(),
        }
    }
}

/// Cumulative deactivations carried by a (possibly chained) snapshot fork.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkDeactivations {
    /// Deactivated device or host names.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub nodes: BTreeSet<String>,
    /// Deactivated interfaces.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub interfaces: BTreeSet<NodeInterface>,
    /// Deactivated explicit Layer 1 links.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub links: BTreeSet<Layer1Edge>,
}

fn same_endpoint(a: &NodeInterface, b: &NodeInterface) -> bool {
    a.node.eq_ignore_ascii_case(&b.node)
        && canonicalize_interface_name(&a.interface) == canonicalize_interface_name(&b.interface)
}

fn same_link(a: &Layer1Edge, b: &Layer1Edge) -> bool {
    (same_endpoint(&a.node1, &b.node1) && same_endpoint(&a.node2, &b.node2))
        || (same_endpoint(&a.node1, &b.node2) && same_endpoint(&a.node2, &b.node1))
}

impl ForkDeactivations {
    /// Returns `true` when nothing is deactivated.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty() && self.interfaces.is_empty() && self.links.is_empty()
    }

    /// Layers a child `fork` on top of these deactivations.
    ///
    /// Restores remove matching entries; the child's deactivations are added.
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotForkError`] when a restore names something that is not
    /// currently deactivated.
    pub fn compose(&self, fork: &SnapshotFork) -> Result<Self, SnapshotForkError> {
        let mut next = self.clone();
        for node in &fork.restore_nodes {
            let before = next.nodes.len();
            next.nodes.retain(|n| !n.eq_ignore_ascii_case(node));
            if next.nodes.len() == before {
                return Err(SnapshotForkError::new(format!(
                    "cannot restore node {node:?}: it is not deactivated in the base snapshot"
                )));
            }
        }
        for iface in &fork.restore_interfaces {
            let before = next.interfaces.len();
            next.interfaces.retain(|i| !same_endpoint(i, iface));
            if next.interfaces.len() == before {
                return Err(SnapshotForkError::new(format!(
                    "cannot restore interface {iface}: it is not deactivated in the base snapshot"
                )));
            }
        }
        next.nodes.extend(fork.deactivate_nodes.iter().cloned());
        next.interfaces
            .extend(fork.deactivate_interfaces.iter().cloned());
        next.links.extend(fork.deactivate_links.iter().cloned());
        Ok(next)
    }

    /// Applies these deactivations to `base`, returning the forked snapshot.
    ///
    /// Deactivated devices are removed, deactivated hosts and interfaces are
    /// marked disabled, and deactivated links are dropped from the explicit
    /// Layer 1 topology in both directions.
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotForkError`] when a node, interface, or link is unknown.
    pub fn apply(&self, base: &NetworkSnapshot) -> Result<NetworkSnapshot, SnapshotForkError> {
        let mut forked = base.clone();
        let (devices, hosts) = self.resolve_nodes(base)?;
        let interfaces = self.resolve_interfaces(base, &devices)?;
        self.remove_links(&mut forked)?;
        for host in hosts {
            if let Some(mut endpoint) = base.host(&host).cloned() {
                endpoint.enabled = false;
                forked = forked.with_host(endpoint);
            }
        }
        let mut modified = std::collections::BTreeMap::new();
        for (device, iface) in interfaces {
            let config = modified
                .entry(device.clone())
                .or_insert_with(|| base.device(&device).cloned());
            if let Some(iface) = config
                .as_mut()
                .and_then(|cfg| cfg.neutral.interfaces.get_mut(&iface))
            {
                iface.enabled = Some(false);
            }
        }
        if !devices.is_empty() {
            let map = forked.devices_mut();
            for device in &devices {
                map.remove(device);
            }
        }
        forked.insert_devices(
            modified
                .into_iter()
                .filter_map(|(name, cfg)| cfg.map(|cfg| (name, cfg))),
        );
        Ok(forked)
    }

    fn resolve_nodes(
        &self,
        base: &NetworkSnapshot,
    ) -> Result<(BTreeSet<String>, BTreeSet<String>), SnapshotForkError> {
        let mut devices = BTreeSet::new();
        let mut hosts = BTreeSet::new();
        for node in &self.nodes {
            if let Some(name) = base.resolve_device_name(node) {
                devices.insert(name.to_owned());
            } else if let Some(host) = base
                .hosts()
                .keys()
                .find(|h| h.eq_ignore_ascii_case(node.trim()))
            {
                hosts.insert(host.clone());
            } else {
                return Err(SnapshotForkError::new(format!(
                    "cannot deactivate node {node:?}: no such device or host"
                )));
            }
        }
        Ok((devices, hosts))
    }

    fn resolve_interfaces(
        &self,
        base: &NetworkSnapshot,
        removed: &BTreeSet<String>,
    ) -> Result<BTreeSet<(String, String)>, SnapshotForkError> {
        let mut resolved = BTreeSet::new();
        for endpoint in &self.interfaces {
            let unknown = || {
                SnapshotForkError::new(format!(
                    "cannot deactivate interface {endpoint}: no such device interface"
                ))
            };
            let device = base
                .resolve_device_name(&endpoint.node)
                .ok_or_else(unknown)?;
            let iface = base
                .resolve_interface_name(device, &endpoint.interface)
                .ok_or_else(unknown)?;
            if !removed.contains(device) {
                resolved.insert((device.to_owned(), iface.to_owned()));
            }
        }
        Ok(resolved)
    }

    fn remove_links(&self, forked: &mut NetworkSnapshot) -> Result<(), SnapshotForkError> {
        if self.links.is_empty() {
            return Ok(());
        }
        let Some(layer1) = forked.raw_layer1() else {
            return Err(SnapshotForkError::new(
                "cannot deactivate links: the snapshot has no explicit Layer 1 topology",
            ));
        };
        let edges: Vec<Layer1Edge> = layer1
            .edges_iter()
            .map(|(a, b)| Layer1Edge::new(a.clone(), b.clone()))
            .collect();
        for link in &self.links {
            if !edges.iter().any(|edge| same_link(edge, link)) {
                return Err(SnapshotForkError::new(format!(
                    "cannot deactivate link {} <-> {}: no such Layer 1 edge",
                    link.node1, link.node2
                )));
            }
        }
        let kept = edges
            .into_iter()
            .filter(|edge| !self.links.iter().any(|link| same_link(edge, link)));
        forked.set_layer1(Layer1Topology::from_edges(kept));
        Ok(())
    }
}

/// Merges `addition` (devices, hosts, Layer 1 edges, BGP announcements) into `base`.
///
/// # Errors
///
/// Returns [`SnapshotForkError`] when `overwrite` is `false` and a device or
/// host in `addition` already exists in `base`.
pub fn merge_snapshots(
    base: &NetworkSnapshot,
    addition: &NetworkSnapshot,
    overwrite: bool,
) -> Result<NetworkSnapshot, SnapshotForkError> {
    if !overwrite {
        let clash = addition
            .devices()
            .keys()
            .chain(addition.hosts().keys())
            .find(|name| base.device(name).is_some() || base.host(name).is_some());
        if let Some(name) = clash {
            return Err(SnapshotForkError::new(format!(
                "added node {name:?} already exists; set overwrite to replace it"
            )));
        }
    }
    let mut merged = base.clone();
    merged.insert_devices(
        addition
            .devices()
            .iter()
            .map(|(name, cfg)| (name.clone(), cfg.clone())),
    );
    for (name, source) in addition.device_sources() {
        merged.set_device_source(name.clone(), source.clone());
    }
    for host in addition.hosts().values() {
        merged = merged.with_host(host.clone());
    }
    for announcement in addition.external_bgp_announcements() {
        merged = merged.with_external_bgp_announcement(announcement.clone());
    }
    if let Some(extra) = addition.raw_layer1() {
        let edges = base
            .raw_layer1()
            .into_iter()
            .chain(std::iter::once(extra))
            .flat_map(Layer1Topology::edges_iter)
            .map(|(a, b)| Layer1Edge::new(a.clone(), b.clone()))
            .collect::<Vec<_>>();
        merged.set_layer1(Layer1Topology::from_edges(edges));
    }
    Ok(merged)
}
