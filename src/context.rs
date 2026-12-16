use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::any::Any;
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;

use crate::response::{Html, IntoResponse, KilatError, KilatResponse};

/// Lightweight request context with Axum-compatible extractors and shared state.
pub struct Ctx {
    pub method: Method,
    pub path: String,
    pub raw_query: String,
    pub headers: HeaderMap,
    pub extensions: http::Extensions,
    params: Vec<(String, String)>,
    domain_params: Vec<(String, String)>,
    body: Option<Incoming>,
    preset_body: Option<Bytes>,
    local_state: HashMap<String, String>,
    app_state: Option<Arc<dyn Any + Send + Sync>>,
    view_engine: Option<Arc<dyn crate::view::ViewEngine>>,
    max_body_size: usize,
}

impl Ctx {
    pub fn new(
        method: Method,
        path: String,
        raw_query: String,
        headers: HeaderMap,
        params: Vec<(String, String)>,
        body: Option<Incoming>,
    ) -> Self {
        Self {
            method,
            path,
            raw_query,
            headers,
            extensions: http::Extensions::new(),
            params,
            domain_params: Vec::new(),
            body,
            preset_body: None,
            local_state: HashMap::new(),
            app_state: None,
            view_engine: None,
            max_body_size: 4 * 1024 * 1024, // 4MB default
        }
    }

    pub(crate) fn with_domain_params(mut self, domain_params: Vec<(String, String)>) -> Self {
        self.domain_params = domain_params;
        self
    }

    pub(crate) fn with_view_engine(
        mut self,
        engine: Option<Arc<dyn crate::view::ViewEngine>>,
    ) -> Self {
        self.view_engine = engine;
        self
    }

    pub(crate) fn with_preset_body(mut self, bytes: Option<Bytes>) -> Self {
        self.preset_body = bytes;
        self
    }

    pub(crate) fn with_extensions(mut self, extensions: http::Extensions) -> Self {
        self.extensions = extensions;
        self
    }

    /// Restore previously read body bytes so downstream extractors/handlers can read them again.
    pub fn restore_body(&mut self, bytes: Bytes) {
        self.preset_body = Some(bytes);
    }

    pub fn raw_params(&self) -> &[(String, String)] {
        &self.params
    }

    /// Run a synchronous Axum-style extractor (`Path`, `Query`, `State`, `Extension`, `HeaderMap`, `Option<T>`).
    pub fn extract<E: crate::extract::FromRequestParts>(&self) -> Result<E, KilatError> {
        E::from_request_parts(self)
    }

    /// Run an asynchronous body extractor (`Json<T>`, `Form<T>`, `Bytes`, `String`).
    pub async fn extract_body<E: crate::extract::FromRequest>(&mut self) -> Result<E, KilatError> {
        E::from_request(self).await
    }

    pub(crate) fn with_app_state(
        mut self,
        state: Option<Arc<dyn Any + Send + Sync>>,
        max_body_size: usize,
    ) -> Self {
        self.app_state = state;
        self.max_body_size = max_body_size;
        self
    }

    /// Access shared application state registered via `Kilat::with_state`.
    pub fn state<T: Send + Sync + 'static>(&self) -> Option<&T> {
        self.app_state.as_ref()?.downcast_ref::<T>()
    }

    /// Get a request header value as `&str`.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// Get a cookie value by name from the `Cookie` header.
    pub fn cookie(&self, name: &str) -> Option<&str> {
        let raw = self.header("cookie")?;
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == name {
                    return Some(v.trim());
                }
            }
        }
        None
    }

    /// Get a path parameter (or domain parameter) by name.
    pub fn param(&self, name: &str) -> Option<&str> {
        for (k, v) in &self.params {
            if k == name {
                return Some(v.as_str());
            }
        }
        for (k, v) in &self.domain_params {
            if k == name {
                return Some(v.as_str());
            }
        }
        None
    }

    /// Get a domain parameter extracted from the `Host` header (e.g. `{tenant}`).
    pub fn domain_param(&self, name: &str) -> Option<&str> {
        for (k, v) in &self.domain_params {
            if k == name {
                return Some(v.as_str());
            }
        }
        None
    }

    /// Parse a path parameter into T (e.g. `u64`, `i32`, `String`).
    pub fn param_parse<T: FromStr>(&self, name: &str) -> Result<T, KilatError> {
        let raw = self
            .param(name)
            .ok_or_else(|| KilatError::bad_request(format!("missing path param: {name}")))?;
        raw.parse::<T>()
            .map_err(|_| KilatError::bad_request(format!("invalid path param: {name}")))
    }

    /// Lazy zero-alloc query parameter lookup.
    pub fn query(&self, name: &str) -> Option<&str> {
        if self.raw_query.is_empty() {
            return None;
        }
        for pair in self.raw_query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == name {
                    return Some(v);
                }
            } else if pair == name {
                return Some("");
            }
        }
        None
    }

    /// Deserialize the query string into a typed struct `T` (Axum `Query<T>` parity).
    pub fn query_as<T: DeserializeOwned>(&self) -> Result<T, KilatError> {
        serde_urlencoded::from_str(&self.raw_query)
            .map_err(|e| KilatError::bad_request(format!("invalid query string: {e}")))
    }

    /// Store a per-request value.
    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.local_state.insert(key.into(), value.into());
    }

    /// Retrieve a per-request value.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.local_state.get(key).map(|s| s.as_str())
    }

    /// Read raw request body bytes with `max_body_size` protection.
    pub async fn body_bytes(&mut self) -> Result<Bytes, KilatError> {
        if let Some(bytes) = self.preset_body.take() {
            if self.max_body_size > 0 && bytes.len() > self.max_body_size {
                return Err(KilatError::payload_too_large("request body exceeds limit"));
            }
            return Ok(bytes);
        }
        let Some(incoming) = self.body.take() else {
            return Ok(Bytes::new());
        };
        let collected = incoming
            .collect()
            .await
            .map_err(|e| KilatError::bad_request(e.to_string()))?;
        let bytes = collected.to_bytes();
        if self.max_body_size > 0 && bytes.len() > self.max_body_size {
            return Err(KilatError::payload_too_large("request body exceeds limit"));
        }
        Ok(bytes)
    }

    /// Parse JSON request body into `T` (Axum `Json<T>` parity).
    pub async fn json_body<T: DeserializeOwned>(&mut self) -> Result<T, KilatError> {
        let bytes = self.body_bytes().await?;
        serde_json::from_slice(&bytes)
            .map_err(|e| KilatError::bad_request(format!("invalid JSON body: {e}")))
    }

    /// Parse URL-encoded form body into `T` (Axum `Form<T>` parity).
    pub async fn form<T: DeserializeOwned>(&mut self) -> Result<T, KilatError> {
        let bytes = self.body_bytes().await?;
        serde_urlencoded::from_bytes(&bytes)
            .map_err(|e| KilatError::bad_request(format!("invalid form body: {e}")))
    }

    /// Plain text response.
    pub fn text(&self, status: StatusCode, body: impl Into<Bytes>) -> KilatResponse {
        let mut res = http::Response::new(Full::new(body.into()));
        *res.status_mut() = status;
        res.headers_mut().insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        res
    }

    /// HTML response (HTML-first SSR friendly).
    pub fn html(&self, status: StatusCode, body: impl Into<Bytes>) -> KilatResponse {
        (status, Html(body.into())).into_response()
    }

    /// Render a template via the attached `ViewEngine` (`text/html; charset=utf-8`).
    pub fn render(
        &self,
        status: StatusCode,
        name: &str,
        data: impl Serialize,
    ) -> KilatResponse {
        let json_data = match serde_json::to_value(data) {
            Ok(v) => v,
            Err(e) => {
                return self.text(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("View data serialization error: {e}"),
                );
            }
        };

        let rendered = if let Some(engine) = &self.view_engine {
            engine.render(name, &json_data)
        } else if let Some(view) = self.state::<crate::view::KilatView>() {
            view.render(name, &json_data)
        } else {
            Err("no ViewEngine configured on Kilat".to_string())
        };

        match rendered {
            Ok(html) => (status, Html(html)).into_response(),
            Err(e) => self.text(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("View render error: {e}"),
            ),
        }
    }

    /// JSON response.
    pub fn json<T: Serialize>(&self, status: StatusCode, value: &T) -> KilatResponse {
        match serde_json::to_vec(value) {
            Ok(vec) => {
                let mut res = http::Response::new(Full::new(Bytes::from(vec)));
                *res.status_mut() = status;
                res.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                res
            }
            Err(e) => self.text(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("JSON serialization error: {e}"),
            ),
        }
    }

    /// Redirect response.
    pub fn redirect(&self, status: StatusCode, location: &str) -> KilatResponse {
        let mut res = http::Response::new(Full::new(Bytes::new()));
        *res.status_mut() = status;
        if let Ok(val) = HeaderValue::from_str(location) {
            res.headers_mut().insert(http::header::LOCATION, val);
        }
        res
    }

    /// Build a response with custom header.
    pub fn with_header(
        mut res: KilatResponse,
        name: HeaderName,
        value: HeaderValue,
    ) -> KilatResponse {
        res.headers_mut().insert(name, value);
        res
    }
}
