//! Node consumption tracking and residual `Tree` projection.
//!
//! During lowering, a [`crate::PlatformCodec`] marks every consumed [`NodeId`]
//! in a [`ConsumedNodes`] bitset. [`ResidualConfig::from_unconsumed`] then
//! projects all remaining unconsumed leaves — together with their minimal
//! canonical ancestor section headers — into a first-class
//! [`hier_config_core::Tree`], pruning any container whose descendants were all
//! consumed.

use crate::device::SourceProvenance;
use crate::schema::StructureId;
use crate::secret::redact_lineage;
use hier_config_core::{Driver, DriverRules, NodeId, Platform, Tree, TreeError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Maps each lowered [`StructureId`] to the source [`NodeId`] root(s) in the
/// canonicalized [`Tree`] that defined it.
pub type DefinitionProvenance = BTreeMap<StructureId, Vec<NodeId>>;

/// Compact bitset tracking which [`NodeId`]s in a canonicalized [`Tree`] were
/// consumed during lowering, alongside [`DefinitionProvenance`] spans for
/// demand-driven pruning under [`crate::LoweringMode::ActiveOnly`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConsumedNodes {
    words: Vec<u64>,
    /// Source tree root [`NodeId`]s defining each lowered [`StructureId`].
    pub definition_spans: DefinitionProvenance,
    /// Optional CLI line-text provenance retained only when `LoweringOptions::retain_provenance == true`.
    pub provenance: Option<SourceProvenance>,
    /// Source tree [`NodeId`]s intentionally skipped by the active [`crate::LoweringMode`]
    /// (e.g. Ring 1b/Ring 2 stanzas under [`crate::LoweringMode::ForwardingOnly`])
    /// so residual projection tags them in [`ResidualConfig::dormant_roots`].
    pub skipped_by_mode_roots: BTreeSet<NodeId>,
}

impl ConsumedNodes {
    /// Creates an empty [`ConsumedNodes`] bitset.
    pub const fn new() -> Self {
        Self {
            words: Vec::new(),
            definition_spans: BTreeMap::new(),
            provenance: None,
            skipped_by_mode_roots: BTreeSet::new(),
        }
    }

    /// Creates a [`ConsumedNodes`] bitset pre-sized for `capacity` node indices.
    pub fn with_capacity(capacity: usize) -> Self {
        let word_count = capacity.div_ceil(64);
        Self {
            words: vec![0; word_count],
            definition_spans: BTreeMap::new(),
            provenance: None,
            skipped_by_mode_roots: BTreeSet::new(),
        }
    }

    /// Creates a [`ConsumedNodes`] bitset pre-sized for all active nodes in `tree`.
    pub fn for_tree(tree: &Tree) -> Self {
        Self::for_tree_with_provenance(tree, false)
    }

    /// Creates a [`ConsumedNodes`] bitset pre-sized for `tree`, optionally collecting
    /// CLI source-line provenance into [`SourceProvenance`].
    pub fn for_tree_with_provenance(tree: &Tree, retain_provenance: bool) -> Self {
        let max_index = tree
            .arena
            .iter()
            .map(|(id, _)| id.index as usize)
            .max()
            .map_or(0, |idx| idx + 1);
        let mut consumed = Self::with_capacity(max_index);
        if retain_provenance {
            consumed.provenance = Some(SourceProvenance::default());
        }
        consumed
    }

    /// Marks `id` as consumed.
    pub fn mark(&mut self, id: NodeId) {
        let idx = id.index as usize;
        let word_idx = idx / 64;
        let bit_idx = idx % 64;
        if word_idx >= self.words.len() {
            self.words.resize(word_idx + 1, 0);
        }
        self.words[word_idx] |= 1_u64 << bit_idx;
    }

    /// Marks `id` and every descendant beneath it in `tree` as consumed.
    pub fn mark_subtree(&mut self, tree: &Tree, id: NodeId) {
        self.mark(id);
        for descendant in tree.descendants(id) {
            self.mark(descendant);
        }
    }

    /// Clears the consumed mark for `id`.
    pub fn unmark(&mut self, id: NodeId) {
        let idx = id.index as usize;
        let word_idx = idx / 64;
        let bit_idx = idx % 64;
        if let Some(word) = self.words.get_mut(word_idx) {
            *word &= !(1_u64 << bit_idx);
        }
    }

    /// Clears the consumed mark for `root` and every descendant beneath it in `tree`.
    pub fn unmark_subtree(&mut self, tree: &Tree, root: NodeId) {
        self.unmark(root);
        for descendant in tree.descendants(root) {
            self.unmark(descendant);
        }
    }

    /// Records `node_id` as a source definition root for `id`.
    pub fn record_definition(&mut self, id: StructureId, node_id: NodeId) {
        let spans = self.definition_spans.entry(id).or_default();
        if !spans.contains(&node_id) {
            spans.push(node_id);
        }
    }

    /// Records a source CLI line defining `id` when provenance retention is enabled.
    pub fn record_definition_line(&mut self, id: StructureId, line: impl Into<String>) {
        if let Some(prov) = &mut self.provenance {
            prov.definition_lines
                .entry(id)
                .or_default()
                .push(line.into());
        }
    }

    /// Records a source CLI line referencing `target` at `context` when provenance retention is enabled.
    pub fn record_reference_line(
        &mut self,
        target: StructureId,
        context: impl Into<String>,
        line: impl Into<String>,
    ) {
        if let Some(prov) = &mut self.provenance {
            prov.reference_lines
                .insert((target, context.into()), line.into());
        }
    }

    /// Returns the recorded source definition root [`NodeId`]s for `id`, if any.
    #[must_use]
    pub fn definition_nodes(&self, id: &StructureId) -> &[NodeId] {
        self.definition_spans.get(id).map_or(&[], Vec::as_slice)
    }

    /// Marks `id` as intentionally skipped by the active [`crate::LoweringMode`]
    /// so residual projection tags it in [`ResidualConfig::dormant_roots`].
    pub fn mark_skipped_by_mode(&mut self, id: NodeId) {
        self.skipped_by_mode_roots.insert(id);
    }

    /// Returns `true` if `id` has been marked as consumed.
    pub fn is_consumed(&self, id: NodeId) -> bool {
        let idx = id.index as usize;
        let word_idx = idx / 64;
        let bit_idx = idx % 64;
        self.words
            .get(word_idx)
            .is_some_and(|word| (word & (1_u64 << bit_idx)) != 0)
    }

    /// Returns the total number of marked node indices.
    pub fn consumed_count(&self) -> usize {
        self.words
            .iter()
            .map(|word| word.count_ones() as usize)
            .sum()
    }
}

/// Unmodeled vendor-specific commands preserved alongside a [`crate::NeutralConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidualConfig {
    /// Platform from which the residual commands originated, or `None` when
    /// constructed programmatically without vendor lowering.
    pub source_platform: Option<Platform>,
    /// Arena-backed `hier_config_core::Tree` holding unmodeled commands under
    /// their canonical ancestor section headers (`Box`-indirected so `DeviceConfig`
    /// stays `<= 336 B` on the stack).
    pub tree: Box<Tree>,
    /// Root node indices (`NodeId::index`) in [`Self::tree`] that represent
    /// intentionally dormant (unapplied or disabled) policy/object definitions
    /// rather than genuinely unmodeled vendor syntax.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub dormant_roots: BTreeSet<u32>,
}

impl Default for ResidualConfig {
    fn default() -> Self {
        Self::empty()
    }
}

impl ResidualConfig {
    /// Creates an empty [`ResidualConfig`] with no associated source platform.
    pub fn empty() -> Self {
        let driver = Driver {
            platform: Platform::Generic,
            rules: DriverRules::default(),
            negation_prefix: "no ".to_string(),
            declaration_prefix: String::new(),
        };
        Self {
            source_platform: None,
            tree: Box::new(Tree::new(driver)),
            dormant_roots: BTreeSet::new(),
        }
    }

    /// Creates an empty [`ResidualConfig`] tagged with `platform`.
    ///
    /// Uses a lightweight empty `Driver` (`DriverRules::default()`) instead of
    /// cloning the full `~28.5 KiB` stock ruleset, keeping memory overhead near
    /// zero for thousands of devices loaded with `retain_residual = false`.
    pub fn empty_for_platform(platform: Platform) -> Self {
        let driver = Driver {
            platform,
            rules: DriverRules::default(),
            negation_prefix: "no ".to_string(),
            declaration_prefix: String::new(),
        };
        Self {
            source_platform: Some(platform),
            tree: Box::new(Tree::new(driver)),
            dormant_roots: BTreeSet::new(),
        }
    }

    /// Returns `true` when there are no residual commands.
    pub fn is_empty(&self) -> bool {
        self.tree.is_empty()
    }

    /// Returns the total number of nodes (headers + leaves) in the residual tree.
    pub fn len(&self) -> usize {
        self.tree.len()
    }

    /// Returns `true` if `node_id` or any of its ancestors in [`Self::tree`]
    /// is recorded in [`Self::dormant_roots`].
    #[must_use]
    pub fn is_dormant_lineage(&self, node_id: NodeId) -> bool {
        if self.dormant_roots.is_empty() {
            return false;
        }
        let mut current = Some(node_id);
        while let Some(id) = current {
            if id == self.tree.root {
                break;
            }
            if self.dormant_roots.contains(&id.index) {
                return true;
            }
            current = self.tree.get(id).and_then(|node| node.parent);
        }
        false
    }

    /// Projects all unconsumed nodes from `tree` into a [`ResidualConfig`].
    ///
    /// - Every leaf node not marked in `consumed` is retained together with its
    ///   minimal canonical ancestor container headers from `tree.root`.
    /// - Any container node whose subtree contains zero unconsumed leaves is
    ///   pruned so empty sections never leak into the residual tree.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError`] if copying a node into the residual tree fails.
    pub fn from_unconsumed(tree: &Tree, consumed: &ConsumedNodes) -> Result<Self, TreeError> {
        Self::from_unconsumed_with_dormant(tree, consumed, &BTreeSet::new())
    }

    /// Projects all unconsumed nodes from `tree` into a [`ResidualConfig`],
    /// recording the destination [`NodeId::index`] of every copied node whose
    /// source [`NodeId`] appears in `dormant_source_roots` inside
    /// [`Self::dormant_roots`].
    ///
    /// # Errors
    ///
    /// Returns [`TreeError`] if copying a node into the residual tree fails.
    pub fn from_unconsumed_with_dormant(
        tree: &Tree,
        consumed: &ConsumedNodes,
        dormant_source_roots: &BTreeSet<NodeId>,
    ) -> Result<Self, TreeError> {
        let slot_bound = tree
            .arena
            .iter()
            .map(|(id, _)| id.index as usize)
            .max()
            .map_or(0, |idx| idx + 1);

        let mut include = vec![false; slot_bound];

        // Post-order traversal via explicit stack to mark every node that is an
        // unconsumed leaf or has at least one unconsumed descendant leaf.
        let mut stack: Vec<(NodeId, bool)> = Vec::new();
        for child_id in tree.arena[tree.root].children.iter() {
            stack.push((child_id, false));
        }

        while let Some((node_id, visited)) = stack.pop() {
            let Some(node) = tree.get(node_id) else {
                continue;
            };
            if node.is_leaf() {
                include[node_id.index as usize] = !consumed.is_consumed(node_id);
            } else if visited {
                let any_child_included = node
                    .children
                    .iter()
                    .any(|child_id| include[child_id.index as usize]);
                include[node_id.index as usize] = any_child_included;
            } else {
                stack.push((node_id, true));
                for child_id in node.children.iter() {
                    stack.push((child_id, false));
                }
            }
        }

        let mut residual_tree = Tree::new(tree.driver.clone());
        let residual_root = residual_tree.root;
        let mut dormant_roots = BTreeSet::new();
        copy_included_children(
            tree,
            tree.root,
            &mut residual_tree,
            residual_root,
            &include,
            dormant_source_roots,
            &mut dormant_roots,
        )?;

        Ok(Self {
            source_platform: Some(tree.driver.platform),
            tree: Box::new(residual_tree),
            dormant_roots,
        })
    }

    /// Returns the full ancestor-to-leaf command lineage for every leaf node in
    /// the residual tree, in deterministic tree traversal order.
    pub fn leaf_lineages(&self) -> Vec<Vec<String>> {
        self.tree
            .descendants(self.tree.root)
            .filter(|&id| {
                self.tree
                    .get(id)
                    .is_some_and(hier_config_core::Node::is_leaf)
            })
            .map(|id| self.tree.path(id))
            .collect()
    }

    /// Returns up to `max_samples` secret-redacted leaf lineages for error reporting.
    pub fn redacted_sample_lineages(&self, max_samples: usize) -> Vec<Vec<String>> {
        self.leaf_lineages()
            .into_iter()
            .take(max_samples)
            .map(|lineage| redact_lineage(&lineage))
            .collect()
    }
}

fn copy_included_children(
    source: &Tree,
    source_parent: NodeId,
    dest: &mut Tree,
    dest_parent: NodeId,
    include: &[bool],
    dormant_source_roots: &BTreeSet<NodeId>,
    dormant_roots: &mut BTreeSet<u32>,
) -> Result<(), TreeError> {
    let mut stack: Vec<(NodeId, NodeId)> = vec![(source_parent, dest_parent)];
    while let Some((src_parent, dst_parent)) = stack.pop() {
        let children: Vec<NodeId> = source.arena[src_parent]
            .children
            .iter()
            .filter(|child_id| {
                include
                    .get(child_id.index as usize)
                    .copied()
                    .unwrap_or(false)
            })
            .collect();

        // Copy children in original order, then push onto stack in reverse so
        // DFS visits subtrees in original source order.
        let mut next_pairs = Vec::with_capacity(children.len());
        for child_id in children {
            let new_dest = dest.add_shallow_copy_of(dst_parent, source, child_id, false)?;
            if dormant_source_roots.contains(&child_id) {
                dormant_roots.insert(new_dest.index);
            }
            if source
                .get(child_id)
                .is_some_and(hier_config_core::Node::is_branch)
            {
                next_pairs.push((child_id, new_dest));
            }
        }
        for pair in next_pairs.into_iter().rev() {
            stack.push(pair);
        }
    }
    Ok(())
}
