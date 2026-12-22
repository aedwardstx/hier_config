//! Axum HTTP error response adapter for [`hier_config_runtime::ServerError`].

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use hier_config_runtime::{ErrorBody, ServerError};

/// Maps a [`ServerError`] to its Axum [`StatusCode`].
pub const fn server_error_status_code(err: &ServerError) -> StatusCode {
    match err {
        ServerError::BadRequest(_) => StatusCode::BAD_REQUEST,
        ServerError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
        ServerError::Forbidden(_) | ServerError::PathSandboxViolation(_) => StatusCode::FORBIDDEN,
        ServerError::NotFound(_) => StatusCode::NOT_FOUND,
        ServerError::InsecureBind(_) | ServerError::Internal(_) => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

/// Converts a [`ServerError`] into a JSON Axum [`Response`].
pub fn server_error_into_response(err: &ServerError) -> Response {
    let status = server_error_status_code(err);
    let body = ErrorBody {
        code: err.code().to_string(),
        error: err.to_string(),
    };
    (status, Json(body)).into_response()
}

/// Thin Axum [`IntoResponse`] wrapper around [`ServerError`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpError(pub ServerError);

impl From<ServerError> for HttpError {
    fn from(err: ServerError) -> Self {
        Self(err)
    }
}

impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        server_error_into_response(&self.0)
    }
}
