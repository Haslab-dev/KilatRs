use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::collections::HashMap;

pub type KilatResponse = http::Response<Full<Bytes>>;

/// Lightweight request context inspired by KilatJS.
pub struct Ctx {
    pub method: Method,
    pub path: String,
    pub raw_query: String,
    pub headers: HeaderMap,
    params: Vec<(String, String)>,
    body: Option<Incoming>,
    state: HashMap<String, String>,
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
            params,
            body,
            state: HashMap::new(),
        }
    }

    /// Get a path parameter by name.
    pub fn param(&self, name: &str) -> Option<&str> {
        for (k, v) in &self.params {
            if k == name {
                return Some(v.as_str());
            }
        }
        None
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

    /// Store a value in per-request state.
    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.state.insert(key.into(), value.into());
    }

    /// Retrieve a value from per-request state.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.state.get(key).map(|s| s.as_str())
    }

    /// Read raw request body bytes.
    pub async fn body_bytes(&mut self) -> Result<Bytes, String> {
        let Some(incoming) = self.body.take() else {
            return Ok(Bytes::new());
        };
        let collected = incoming.collect().await.map_err(|e| e.to_string())?;
        Ok(collected.to_bytes())
    }

    /// Parse JSON request body into T.
    pub async fn json_body<T: DeserializeOwned>(&mut self) -> Result<T, String> {
        let bytes = self.body_bytes().await?;
        serde_json::from_slice(&bytes).map_err(|e| e.to_string())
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
        let mut res = http::Response::new(Full::new(body.into()));
        *res.status_mut() = status;
        res.headers_mut().insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        res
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
