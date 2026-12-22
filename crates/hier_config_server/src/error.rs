//! Structured server errors and Axum HTTP error responses.

use std::fmt;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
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

/// Errors produced by `hier_config_server`.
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
    /// Corresponding HTTP status code.
    pub const fn status_code(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) | Self::PathSandboxViolation(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::InsecureBind(_) | Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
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

impl IntoResponse for ServerError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let body = ErrorBody {
            code: self.code().to_string(),
            error: self.to_string(),
        };
        (status, Json(body)).into_response()
    }
}
