//! Embedded self-contained Studio CSS & bundled TypeScript assets (zero external CDNs).
//!
//! Built deterministically from `crates/hier_config_ui/web/` via `bun run build` and checked
//! into Git so `cargo build` and `cargo test` never require `bun` or network access.

/// Self-contained Studio CSS embedded directly into the SSR `<style>` block.
pub const STUDIO_CSS: &str = include_str!("../assets/dist/studio.css");

/// Self-contained Studio TypeScript/Preact bundle embedded directly into the SSR `<script>` block.
pub const STUDIO_JS: &str = include_str!("../assets/dist/studio.js");
