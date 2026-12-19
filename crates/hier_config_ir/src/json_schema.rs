//! Rust-native Draft 2020-12 JSON Schema for [`NeutralConfig`] v1.
//!
//! Embedded directly from `schemas/neutral_config.v1.schema.json`, which is
//! auto-generated from `crates/hier_config_ir/src/*.rs` by
//! `scripts/generate_neutral_schema.py` with zero external runtime or Python
//! dependencies. Covers 100% of Ring 1 structs and enums reachable from
//! [`NeutralConfig`] with `"additionalProperties": false` on every struct
//! `$def` (keeping `NeutralConfig.custom` open).

use crate::schema::NeutralConfig;

/// Canonical Draft 2020-12 JSON Schema for [`NeutralConfig`] v1.
pub const NEUTRAL_CONFIG_SCHEMA_V1: &str =
    include_str!("../../../schemas/neutral_config.v1.schema.json");

impl NeutralConfig {
    /// Returns the canonical Draft 2020-12 JSON Schema for [`NeutralConfig`] v1.
    #[must_use]
    pub const fn json_schema() -> &'static str {
        NEUTRAL_CONFIG_SCHEMA_V1
    }
}
