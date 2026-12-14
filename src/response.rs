use bytes::Bytes;
use http::{HeaderValue, StatusCode};
use http_body_util::Full;
use serde::Serialize;

pub type KilatResponse = http::Response<Full<Bytes>>;

/// Trait for types that can be converted into an HTTP response (Axum IntoResponse parity).
pub trait IntoResponse {
    fn into_response(self) -> KilatResponse;
}

impl IntoResponse for KilatResponse {
    #[inline]
    fn into_response(self) -> KilatResponse {
        self
    }
}

impl IntoResponse for &'static str {
    #[inline]
    fn into_response(self) -> KilatResponse {
        let mut res = http::Response::new(Full::new(Bytes::from_static(self.as_bytes())));
        res.headers_mut().insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        res
    }
}

impl IntoResponse for String {
    #[inline]
    fn into_response(self) -> KilatResponse {
        let mut res = http::Response::new(Full::new(Bytes::from(self)));
        res.headers_mut().insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        res
    }
}

impl IntoResponse for Bytes {
    #[inline]
    fn into_response(self) -> KilatResponse {
        let mut res = http::Response::new(Full::new(self));
        res.headers_mut().insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        res
    }
}

impl IntoResponse for Vec<u8> {
    #[inline]
    fn into_response(self) -> KilatResponse {
        Bytes::from(self).into_response()
    }
}

impl IntoResponse for StatusCode {
    #[inline]
    fn into_response(self) -> KilatResponse {
        let mut res = http::Response::new(Full::new(Bytes::new()));
        *res.status_mut() = self;
        res
    }
}

impl<R: IntoResponse> IntoResponse for (StatusCode, R) {
    #[inline]
    fn into_response(self) -> KilatResponse {
        let mut res = self.1.into_response();
        *res.status_mut() = self.0;
        res
    }
}

impl<T: IntoResponse, E: IntoResponse> IntoResponse for Result<T, E> {
    #[inline]
    fn into_response(self) -> KilatResponse {
        match self {
            Ok(v) => v.into_response(),
            Err(e) => e.into_response(),
        }
    }
}

/// HTML response wrapper (Axum Html<T> parity).
#[derive(Debug, Clone)]
pub struct Html<T>(pub T);

impl<T: Into<Bytes>> IntoResponse for Html<T> {
    #[inline]
    fn into_response(self) -> KilatResponse {
        let mut res = http::Response::new(Full::new(self.0.into()));
        res.headers_mut().insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        res
    }
}

/// JSON wrapper for responses & extraction (Axum Json<T> parity).
#[derive(Debug, Clone)]
pub struct Json<T>(pub T);

impl<T: Serialize> IntoResponse for Json<T> {
    #[inline]
    fn into_response(self) -> KilatResponse {
        match serde_json::to_vec(&self.0) {
            Ok(vec) => {
                let mut res = http::Response::new(Full::new(Bytes::from(vec)));
                res.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                res
            }
            Err(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("JSON serialization error: {e}"),
            )
                .into_response(),
        }
    }
}

/// Structured HTTP error type.
#[derive(Debug, Clone)]
pub struct KilatError {
    pub status: StatusCode,
    pub message: String,
}

impl KilatError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, msg)
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, msg)
    }

    pub fn payload_too_large(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, msg)
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, msg)
    }
}

impl IntoResponse for KilatError {
    fn into_response(self) -> KilatResponse {
        let body = serde_json::json!({ "error": self.message });
        (self.status, Json(body)).into_response()
    }
}
