//! Pluggable authentication, 3-tier [`Principal`] capabilities, loopback bind
//! guard, and structured `tracing` audit middleware.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use axum::extract::{Request, State};
use axum::http::HeaderMap;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

use crate::error::ServerError;
use crate::registry::AppState;

/// Coarse 3-tier authorization capability.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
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

/// Authenticated caller identity attached to every HTTP, UI, and MCP request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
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

/// Built-in authentication modes for `hier_config_server`.
#[derive(Debug, Clone, Default)]
pub enum AuthMode {
    /// Localhost-only unauthenticated mode (default).
    #[default]
    None,
    /// Trust reverse-proxy identity headers (e.g., `oauth2-proxy`, Caddy, Nginx).
    ProxyHeaders {
        /// Header carrying the authenticated username (default `X-Forwarded-User`).
        user_header: String,
        /// Header carrying comma-separated groups (default `X-Forwarded-Groups`).
        groups_header: String,
        /// Groups granted [`Capability::Admin`].
        admin_groups: Vec<String>,
        /// Groups granted [`Capability::Mutate`].
        mutate_groups: Vec<String>,
    },
    /// Static SHA-256 hashed bearer tokens mapped to `(subject, Capability)`.
    BearerToken {
        /// Map from SHA-256 digest of raw token to `(subject, Capability)`.
        tokens: BTreeMap<[u8; 32], (String, Capability)>,
    },
}

/// Authentication and security boundary configuration.
#[derive(Debug, Clone, Default)]
pub struct AuthConfig {
    /// Active authentication mode.
    pub mode: AuthMode,
    /// Global `--read-only` switch capping all principals to [`Capability::ReadOnly`].
    pub read_only: bool,
    /// Explicitly allow binding to non-loopback addresses when `mode` is [`AuthMode::None`].
    pub allow_insecure_bind: bool,
    /// Optional allowed CORS origin (disabled by default when `None`).
    pub cors_allow_origin: Option<String>,
}

/// Computes the SHA-256 digest of a raw bearer token.
pub fn hash_bearer_token(raw: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0_u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Constant-time 32-byte digest comparison.
fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0_u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Enforces the loopback bind guard: refuses non-loopback bind addresses unless
/// an auth mode is configured or `--allow-insecure-bind` is explicitly set.
///
/// # Errors
///
/// Returns [`ServerError::InsecureBind`] when binding non-loopback without auth.
pub fn validate_bind_addr(addr: SocketAddr, auth: &AuthConfig) -> Result<(), ServerError> {
    let is_loopback = match addr.ip() {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    };
    if !is_loopback && matches!(auth.mode, AuthMode::None) && !auth.allow_insecure_bind {
        return Err(ServerError::InsecureBind(format!(
            "refusing to bind to non-loopback address {addr} with auth=none; \
             configure --auth proxy-headers / --auth bearer-token or pass --allow-insecure-bind"
        )));
    }
    Ok(())
}

/// Authenticates an incoming HTTP request's headers against `auth`.
///
/// # Errors
///
/// Returns [`ServerError::Unauthorized`] when credentials are missing or invalid.
pub fn authenticate_headers(
    headers: &HeaderMap,
    auth: &AuthConfig,
) -> Result<Principal, ServerError> {
    let mut principal = match &auth.mode {
        AuthMode::None => Principal::local_default(auth.read_only),
        AuthMode::ProxyHeaders {
            user_header,
            groups_header,
            admin_groups,
            mutate_groups,
        } => {
            let subject = headers
                .get(user_header)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ServerError::Unauthorized(format!("missing required header '{user_header}'"))
                })?
                .to_string();

            let groups: Vec<String> = headers
                .get(groups_header)
                .and_then(|v| v.to_str().ok())
                .map_or_default(|raw| {
                    raw.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .collect()
                });

            let capability = if admin_groups.iter().any(|g| groups.contains(g)) {
                Capability::Admin
            } else if mutate_groups.iter().any(|g| groups.contains(g))
                || (admin_groups.is_empty() && mutate_groups.is_empty())
            {
                Capability::Mutate
            } else {
                Capability::ReadOnly
            };

            Principal {
                subject,
                capability,
                groups,
            }
        }
        AuthMode::BearerToken { tokens } => {
            let raw_header = headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    ServerError::Unauthorized("missing Authorization: Bearer header".to_string())
                })?;
            let raw_token = raw_header
                .strip_prefix("Bearer ")
                .or_else(|| raw_header.strip_prefix("bearer "))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ServerError::Unauthorized("invalid Authorization header format".to_string())
                })?;
            let digest = hash_bearer_token(raw_token);
            let mut matched: Option<(String, Capability)> = None;
            for (stored_digest, (subject, cap)) in tokens {
                if constant_time_eq(stored_digest, &digest) {
                    matched = Some((subject.clone(), *cap));
                }
            }
            let (subject, capability) = matched
                .ok_or_else(|| ServerError::Unauthorized("invalid bearer token".to_string()))?;
            Principal {
                subject,
                capability,
                groups: Vec::new(),
            }
        }
    };

    if auth.read_only {
        principal.capability = Capability::ReadOnly;
    }

    Ok(principal)
}

fn classify_surface(path: &str) -> &'static str {
    if path.starts_with("/api/v1/") {
        "rest"
    } else if path.starts_with("/mcp") {
        "mcp"
    } else {
        "ui"
    }
}

fn extract_snapshot_from_path(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("/api/v1/snapshots/")?;
    let id = rest.split('/').next()?;
    if id.is_empty() { None } else { Some(id) }
}

/// Unified Axum middleware authenticating every request into a [`Principal`]
/// extension and emitting structured `tracing` audit log events.
pub async fn auth_and_audit_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let started = Instant::now();
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let surface = classify_surface(&path);
    let snapshot = extract_snapshot_from_path(&path).unwrap_or("-").to_string();

    if path == "/healthz" {
        return next.run(req).await;
    }

    let principal = match authenticate_headers(req.headers(), &state.auth) {
        Ok(p) => p,
        Err(err) => {
            let status = err.status_code().as_u16();
            tracing::warn!(
                target: "hier_config_server::audit",
                subject = "anonymous",
                capability = "none",
                surface,
                action = %format!("{method} {path}"),
                snapshot = %snapshot,
                duration_ms = started.elapsed().as_millis(),
                status,
                "authentication rejected"
            );
            return err.into_response();
        }
    };

    let subject = principal.subject.clone();
    let capability = principal.capability.as_str();
    req.extensions_mut().insert(principal);

    let response = next.run(req).await;
    let status = response.status().as_u16();

    tracing::info!(
        target: "hier_config_server::audit",
        subject = %subject,
        capability,
        surface,
        action = %format!("{method} {path}"),
        snapshot = %snapshot,
        duration_ms = started.elapsed().as_millis(),
        status,
        "audit"
    );

    response
}
