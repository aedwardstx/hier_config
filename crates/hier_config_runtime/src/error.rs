//! Structured runtime errors shared across CLI, server, UI, and MCP layers.

use std::fmt;

use serde::{Deserialize, Serialize};
#[cfg(feature = "openapi")]
use utoipa::ToSchema;

/// JSON error payload returned by REST endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ErrorBody {
    /// Machine-readable error code.
    pub code: String,
    /// Human-readable error message.
    pub error: String,
}

/// Errors produced by `hier_config_runtime` and `hier_config_server`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerError {
    /// Invalid client input or query parameter (`400`).
    BadRequest(String),
    /// Missing or invalid authentication credentials (`401`).
    Unauthorized(String),
    /// Insufficient capability or `--read-only` mode active (`403`).
    Forbidden(String),
    /// Requested snapshot, device, dataset, or stage was not found (`404`).
    NotFound(String),
    /// Path escaped the canonicalized sandbox root (`403`).
    PathSandboxViolation(String),
    /// Refused to bind to a non-loopback address without auth or `--allow-insecure-bind`.
    InsecureBind(String),
    /// Internal server or I/O failure (`500`).
    Internal(String),
}

impl ServerError {
    /// Corresponding HTTP status code as a raw `u16` (transport-agnostic).
    pub const fn http_status_u16(&self) -> u16 {
        match self {
            Self::BadRequest(_) => 400,
            Self::Unauthorized(_) => 401,
            Self::Forbidden(_) | Self::PathSandboxViolation(_) => 403,
            Self::NotFound(_) => 404,
            Self::InsecureBind(_) | Self::Internal(_) => 500,
        }
    }

    /// Stable machine-readable error code string.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::BadRequest(_) => "bad_request",
            Self::Unauthorized(_) => "unauthorized",
            Self::Forbidden(_) => "forbidden",
            Self::NotFound(_) => "not_found",
            Self::PathSandboxViolation(_) => "path_sandbox_violation",
            Self::InsecureBind(_) => "insecure_bind",
            Self::Internal(_) => "internal_error",
        }
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadRequest(msg)
            | Self::Unauthorized(msg)
            | Self::Forbidden(msg)
            | Self::NotFound(msg)
            | Self::PathSandboxViolation(msg)
            | Self::InsecureBind(msg)
            | Self::Internal(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ServerError {}
