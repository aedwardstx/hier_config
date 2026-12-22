//! Transport-agnostic 3-tier caller [`Principal`] and [`Capability`] authorization model.

use serde::{Deserialize, Serialize};
#[cfg(feature = "openapi")]
use utoipa::ToSchema;

use crate::error::ServerError;

/// Coarse 3-tier authorization capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// Read-only inspection, questions, tracing, audits, and graph export.
    ReadOnly,
    /// Read-only operations plus ephemeral in-memory `StagedNetwork` what-if changes and dataset loading.
    Mutate,
    /// Full administrative access.
    Admin,
}

impl Capability {
    /// Machine-readable name for structured audit logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::Mutate => "mutate",
            Self::Admin => "admin",
        }
    }

    /// Returns `true` when `self` satisfies `required`.
    pub const fn allows(self, required: Self) -> bool {
        match (self, required) {
            (Self::Admin, _) | (_, Self::ReadOnly) | (Self::Mutate, Self::Mutate) => true,
            (Self::ReadOnly, Self::Mutate | Self::Admin) | (Self::Mutate, Self::Admin) => false,
        }
    }
}

/// Authenticated caller identity attached to every CLI, HTTP, UI, and MCP request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct Principal {
    /// Subject identifier (e.g., `"local"`, proxy user header, or token label).
    pub subject: String,
    /// Effective capability after applying `--read-only` capping.
    pub capability: Capability,
    /// Optional group memberships (populated from reverse-proxy headers).
    #[serde(default)]
    pub groups: Vec<String>,
}

impl Principal {
    /// Default local administrator principal used in `AuthMode::None` or `mcp-stdio`.
    pub fn local_default(read_only: bool) -> Self {
        Self {
            subject: "local".to_string(),
            capability: if read_only {
                Capability::ReadOnly
            } else {
                Capability::Admin
            },
            groups: Vec::new(),
        }
    }

    /// Verifies this principal has at least `required` capability.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Forbidden`] if insufficient.
    pub fn require(&self, required: Capability) -> Result<(), ServerError> {
        if self.capability.allows(required) {
            Ok(())
        } else {
            Err(ServerError::Forbidden(format!(
                "principal '{}' with capability '{}' cannot perform '{}' operation",
                self.subject,
                self.capability.as_str(),
                required.as_str()
            )))
        }
    }
}
