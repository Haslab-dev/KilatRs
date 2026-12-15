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

/// RFC 7807 / RFC 9457 Problem Details for HTTP APIs (`application/problem+json`).
#[derive(Debug, Clone, Serialize)]
pub struct ProblemDetail {
    #[serde(rename = "type")]
    pub kind: String,
    pub title: String,
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
}

impl ProblemDetail {
    pub fn new(status: StatusCode, title: impl Into<String>, detail: impl Into<String>) -> Self {
        let code = status.as_u16();
        let title_str = title.into();
        let title_final = if title_str.is_empty() {
            status.canonical_reason().unwrap_or("Error").to_string()
        } else {
            title_str
        };
        let detail_str = detail.into();
        Self {
            kind: format!("https://httpstatuses.com/{code}"),
            title: title_final,
            status: code,
            detail: if detail_str.is_empty() { None } else { Some(detail_str) },
            instance: None,
        }
    }

    pub fn with_instance(mut self, instance: impl Into<String>) -> Self {
        self.instance = Some(instance.into());
        self
    }
}

impl IntoResponse for ProblemDetail {
    fn into_response(self) -> KilatResponse {
        let code = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = serde_json::to_vec(&self).unwrap_or_else(|_| b"{}".to_vec());
        let mut res = http::Response::new(Full::new(Bytes::from(bytes)));
        *res.status_mut() = code;
        res.headers_mut().insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        res
    }
}

impl<R: IntoResponse> IntoResponse for (http::HeaderMap, R) {
    #[inline]
    fn into_response(self) -> KilatResponse {
        let mut res = self.1.into_response();
        for (k, v) in self.0.iter() {
            res.headers_mut().append(k.clone(), v.clone());
        }
        res
    }
}

impl<R: IntoResponse> IntoResponse for (StatusCode, http::HeaderMap, R) {
    #[inline]
    fn into_response(self) -> KilatResponse {
        let mut res = self.2.into_response();
        *res.status_mut() = self.0;
        for (k, v) in self.1.iter() {
            res.headers_mut().append(k.clone(), v.clone());
        }
        res
    }
}

/// Axum `Redirect` response helper.
#[derive(Debug, Clone)]
pub struct Redirect {
    status: StatusCode,
    location: String,
}

impl Redirect {
    pub fn to(uri: &str) -> Self {
        Self {
            status: StatusCode::SEE_OTHER,
            location: uri.to_string(),
        }
    }

    pub fn temporary(uri: &str) -> Self {
        Self {
            status: StatusCode::TEMPORARY_REDIRECT,
            location: uri.to_string(),
        }
    }

    pub fn permanent(uri: &str) -> Self {
        Self {
            status: StatusCode::PERMANENT_REDIRECT,
            location: uri.to_string(),
        }
    }
}

impl IntoResponse for Redirect {
    fn into_response(self) -> KilatResponse {
        let mut res = http::Response::new(Full::new(Bytes::new()));
        *res.status_mut() = self.status;
        if let Ok(val) = HeaderValue::from_str(&self.location) {
            res.headers_mut().insert(http::header::LOCATION, val);
        }
        res
    }
}

/// Axum `AppendHeaders` wrapper for adding response headers via tuples.
#[derive(Debug, Clone)]
pub struct AppendHeaders<const N: usize>(pub [(&'static str, &'static str); N]);

impl<const N: usize, R: IntoResponse> IntoResponse for (AppendHeaders<N>, R) {
    fn into_response(self) -> KilatResponse {
        let mut res = self.1.into_response();
        for (k, v) in self.0 .0 {
            if let (Ok(name), Ok(val)) = (
                http::HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                res.headers_mut().append(name, val);
            }
        }
        res
    }
}

/// 204 No Content response.
#[derive(Debug, Clone, Copy)]
pub struct NoContent;

impl IntoResponse for NoContent {
    fn into_response(self) -> KilatResponse {
        StatusCode::NO_CONTENT.into_response()
    }
}

/// 201 Created response wrapper.
#[derive(Debug, Clone)]
pub struct Created<T>(pub T);

impl<T: IntoResponse> IntoResponse for Created<T> {
    fn into_response(self) -> KilatResponse {
        (StatusCode::CREATED, self.0).into_response()
    }
}

/// Server-Sent Events (SSE) builder (Axum `Sse` / `Event` parity).
#[derive(Debug, Clone, Default)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
    pub id: Option<String>,
    pub retry_ms: Option<u64>,
}

impl SseEvent {
    pub fn data(data: impl Into<String>) -> Self {
        Self {
            data: data.into(),
            ..Default::default()
        }
    }

    pub fn event(mut self, name: impl Into<String>) -> Self {
        self.event = Some(name.into());
        self
    }

    pub fn id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    pub fn retry(mut self, ms: u64) -> Self {
        self.retry_ms = Some(ms);
        self
    }

    pub fn encode(&self) -> String {
        let mut out = String::new();
        if let Some(id) = &self.id {
            out.push_str(&format!("id: {id}\n"));
        }
        if let Some(ev) = &self.event {
            out.push_str(&format!("event: {ev}\n"));
        }
        if let Some(ms) = self.retry_ms {
            out.push_str(&format!("retry: {ms}\n"));
        }
        for line in self.data.lines() {
            out.push_str(&format!("data: {line}\n"));
        }
        out.push('\n');
        out
    }
}

#[derive(Debug, Clone)]
pub struct Sse(pub Vec<SseEvent>);

impl IntoResponse for Sse {
    fn into_response(self) -> KilatResponse {
        let mut buf = String::new();
        for ev in &self.0 {
            buf.push_str(&ev.encode());
        }
        let mut res = http::Response::new(Full::new(Bytes::from(buf)));
        res.headers_mut().insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream; charset=utf-8"),
        );
        res.headers_mut().insert(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-cache"),
        );
        res
    }
}

impl<T: Serialize> IntoResponse for crate::extract::Form<T> {
    fn into_response(self) -> KilatResponse {
        match serde_urlencoded::to_string(&self.0) {
            Ok(encoded) => {
                let mut res = http::Response::new(Full::new(Bytes::from(encoded)));
                res.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/x-www-form-urlencoded"),
                );
                res
            }
            Err(e) => KilatError::internal(format!("form serialization error: {e}")).into_response(),
        }
    }
}
