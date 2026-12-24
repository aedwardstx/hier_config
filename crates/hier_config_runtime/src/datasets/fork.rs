//! What-if snapshot forks of a [`LoadedDataset`].
//!
//! A fork applies a [`SnapshotFork`] spec (deactivations, restores, and added
//! files) to a parent dataset and yields a new in-memory dataset that every
//! question, differential comparison, and dataplane path can use unchanged.

use std::sync::Arc;

use hier_config_questions::Network;
use hier_config_topology::{ForkDeactivations, NetworkSnapshot, SnapshotFork, merge_snapshots};

use super::{DatasetKind, LoadedDataset, NetworkHolder, load_snapshot_dir};
use crate::error::ServerError;

/// Fork lineage retained so a fork can itself be forked and restored.
#[derive(Debug)]
pub(super) struct ForkState {
    /// Parent snapshot plus every `add_files` merge, before deactivations.
    base: Arc<NetworkSnapshot>,
    /// Cumulative deactivations across the fork chain.
    deactivations: ForkDeactivations,
    /// `base` with `deactivations` applied.
    pub(super) snapshot: Arc<NetworkSnapshot>,
}

fn fork_error(err: impl std::fmt::Display) -> ServerError {
    ServerError::BadRequest(err.to_string())
}

impl LoadedDataset {
    /// Derives a what-if dataset from this one by applying `spec`.
    ///
    /// Deactivated devices are removed, deactivated interfaces and hosts are
    /// disabled, and deactivated links are dropped from the Layer 1 topology.
    /// `add_files` merges another snapshot directory first. Forking a fork
    /// layers the new spec on the parent's lineage, so restores undo earlier
    /// deactivations.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::BadRequest`] when the spec names unknown nodes,
    /// interfaces, or links, restores something that is not deactivated, or
    /// adds a node that already exists without `overwrite`.
    pub fn fork(&self, id: impl Into<String>, spec: &SnapshotFork) -> Result<Self, ServerError> {
        let (mut base, inherited) = match &self.fork {
            Some(state) => (Arc::clone(&state.base), state.deactivations.clone()),
            None => (self.snapshot()?, ForkDeactivations::default()),
        };
        let deactivations = inherited.compose(spec).map_err(fork_error)?;
        let mut raw_sources = self.raw_sources.clone();
        if let Some(dir) = &spec.add_files {
            let addition = load_snapshot_dir(format!("{}-add", self.id), dir)?;
            let added = addition.snapshot()?;
            let merged = merge_snapshots(&base, &added, spec.overwrite).map_err(fork_error)?;
            base = Arc::new(merged);
            raw_sources.extend(addition.raw_sources);
        }
        let snapshot = Arc::new(deactivations.apply(&base).map_err(fork_error)?);
        raw_sources.retain(|name, _| snapshot.device(name).is_some());

        let mut network = Network::from_configs(Vec::<(String, String)>::new());
        if let Some(layer1) = snapshot.raw_layer1() {
            network = network.with_layer1(layer1.clone());
        }
        let staged = network
            .stage_neutral(
                snapshot
                    .devices()
                    .iter()
                    .map(|(name, cfg)| (name.clone(), cfg.clone())),
            )
            .map_err(|err| ServerError::Internal(err.to_string()))?;

        let id = id.into();
        let mut forked = Self::new(
            id.clone(),
            DatasetKind::DeclarativeScenario,
            id,
            NetworkHolder::Staged(Arc::new(staged)),
        );
        forked.description = Some(format!("What-if fork of {}", self.id));
        forked.hosts = snapshot.hosts().values().cloned().collect();
        forked.layer1_topology = snapshot.raw_layer1().cloned();
        forked.operational_facts.clone_from(&self.operational_facts);
        forked.isp_configuration.clone_from(&self.isp_configuration);
        forked.fqdn_resolutions.clone_from(&self.fqdn_resolutions);
        forked.isdb_resolutions.clone_from(&self.isdb_resolutions);
        forked.external_bgp_announcements = snapshot.external_bgp_announcements().to_vec();
        forked.builtin_hygiene_checks = self.builtin_hygiene_checks;
        forked.raw_sources = raw_sources;
        forked.fork = Some(Arc::new(ForkState {
            base,
            deactivations,
            snapshot,
        }));
        Ok(forked)
    }
}
