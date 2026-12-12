//! Node consumption tracking and residual `Tree` projection.
//!
//! During lowering, a [`crate::PlatformCodec`] marks every consumed [`NodeId`]
//! in a [`ConsumedNodes`] bitset. [`ResidualConfig::from_unconsumed`] then
//! projects all remaining unconsumed leaves — together with their minimal
//! canonical ancestor section headers — into a first-class
//! [`hier_config_core::Tree`], pruning any container whose descendants were all
//! consumed.

use crate::secret::redact_lineage;
use hier_config_core::{Driver, DriverRules, NodeId, Platform, Tree, TreeError};
use serde::{Deserialize, Serialize};

/// Compact bitset tracking which [`NodeId`]s in a canonicalized [`Tree`] were
/// consumed during lowering.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConsumedNodes {
    words: Vec<u64>,
}

impl ConsumedNodes {
    /// Creates an empty [`ConsumedNodes`] bitset.
    pub const fn new() -> Self {
        Self { words: Vec::new() }
    }

    /// Creates a [`ConsumedNodes`] bitset pre-sized for `capacity` node indices.
    pub fn with_capacity(capacity: usize) -> Self {
        let word_count = capacity.div_ceil(64);
        Self {
            words: vec![0; word_count],
        }
    }

    /// Creates a [`ConsumedNodes`] bitset pre-sized for all active nodes in `tree`.
    pub fn for_tree(tree: &Tree) -> Self {
        let max_index = tree
            .arena
            .iter()
            .map(|(id, _)| id.index as usize)
            .max()
            .map_or(0, |idx| idx + 1);
        Self::with_capacity(max_index)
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
    /// their canonical ancestor section headers.
    pub tree: Tree,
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
            tree: Tree::new(driver),
        }
    }

    /// Creates an empty [`ResidualConfig`] tagged with `platform`.
    pub fn empty_for_platform(platform: Platform) -> Self {
        let driver = (*Driver::cached_for_platform(platform)).clone();
        Self {
            source_platform: Some(platform),
            tree: Tree::new(driver),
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
        copy_included_children(tree, tree.root, &mut residual_tree, residual_root, &include)?;

        Ok(Self {
            source_platform: Some(tree.driver.platform),
            tree: residual_tree,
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
