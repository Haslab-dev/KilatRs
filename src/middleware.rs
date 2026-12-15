use crate::context::Ctx;
use crate::response::{IntoResponse, KilatError, KilatResponse};
use http::{HeaderName, HeaderValue, Method, StatusCode};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub struct Next {
    pub(crate) middlewares: Vec<Middleware>,
    pub(crate) index: usize,
    pub(crate) final_handler: Arc<dyn Fn(Ctx) -> BoxFuture<'static, KilatResponse> + Send + Sync>,
}

impl Next {
    pub fn run(mut self, ctx: Ctx) -> BoxFuture<'static, KilatResponse> {
        if self.index < self.middlewares.len() {
            let mw = self.middlewares[self.index].clone();
            self.index += 1;
            mw(ctx, self)
        } else {
            (self.final_handler)(ctx)
        }
    }
}

pub type Middleware = Arc<dyn Fn(Ctx, Next) -> BoxFuture<'static, KilatResponse> + Send + Sync>;

/// CORS middleware.
pub fn cors() -> Middleware {
    Arc::new(|ctx: Ctx, next: Next| {
        Box::pin(async move {
            if ctx.method == Method::OPTIONS {
                let mut res = ctx.text(StatusCode::NO_CONTENT, "");
                let headers = res.headers_mut();
                headers.insert(
                    HeaderName::from_static("access-control-allow-origin"),
                    HeaderValue::from_static("*"),
                );
                headers.insert(
                    HeaderName::from_static("access-control-allow-methods"),
                    HeaderValue::from_static("GET, POST, PUT, DELETE, PATCH, OPTIONS, HEAD"),
                );
                headers.insert(
                    HeaderName::from_static("access-control-allow-headers"),
                    HeaderValue::from_static("Content-Type, Authorization, X-Request-ID"),
                );
                return res;
            }
            let mut res = next.run(ctx).await;
            let headers = res.headers_mut();
            headers.insert(
                HeaderName::from_static("access-control-allow-origin"),
                HeaderValue::from_static("*"),
            );
            res
        })
    })
}

/// Request logger middleware with status code & latency.
pub fn logger() -> Middleware {
    Arc::new(|ctx: Ctx, next: Next| {
        Box::pin(async move {
            let method = ctx.method.clone();
            let path = ctx.path.clone();
            let start = Instant::now();
            let res = next.run(ctx).await;
            println!("{} | {} {} ({:?})", res.status().as_u16(), method, path, start.elapsed());
            res
        })
    })
}

static REQ_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Request ID middleware (propagates or generates `X-Request-ID`).
pub fn request_id() -> Middleware {
    Arc::new(|mut ctx: Ctx, next: Next| {
        Box::pin(async move {
            let id = match ctx.header("x-request-id") {
                Some(existing) if !existing.is_empty() => existing.to_string(),
                _ => format!("req-{}", REQ_COUNTER.fetch_add(1, Ordering::Relaxed)),
            };
            ctx.set("request_id", id.clone());
            let mut res = next.run(ctx).await;
            if let Ok(val) = HeaderValue::from_str(&id) {
                res.headers_mut()
                    .insert(HeaderName::from_static("x-request-id"), val);
            }
            res
        })
    })
}

/// Timeout middleware returning 408 Request Timeout if execution exceeds `duration`.
pub fn timeout(duration: Duration) -> Middleware {
    Arc::new(move |ctx: Ctx, next: Next| {
        Box::pin(async move {
            match tokio::time::timeout(duration, next.run(ctx)).await {
                Ok(res) => res,
                Err(_) => KilatError::new(StatusCode::REQUEST_TIMEOUT, "Request Timeout").into_response(),
            }
        })
    })
}

/// In-memory fixed-window rate limiter middleware keyed by `x-forwarded-for` / `x-real-ip` / `"local"`.
pub fn rate_limit(max_requests: usize, window: Duration) -> Middleware {
    let buckets: Arc<Mutex<HashMap<String, (usize, Instant)>>> =
        Arc::new(Mutex::new(HashMap::new()));

    Arc::new(move |ctx: Ctx, next: Next| {
        let buckets = Arc::clone(&buckets);
        Box::pin(async move {
            let key = ctx
                .header("x-forwarded-for")
                .or_else(|| ctx.header("x-real-ip"))
                .unwrap_or("local")
                .to_string();

            let allowed = {
                let mut map = buckets.lock().unwrap();
                let now = Instant::now();
                let entry = map.entry(key).or_insert((0, now + window));
                if now > entry.1 {
                    entry.0 = 0;
                    entry.1 = now + window;
                }
                entry.0 += 1;
                entry.0 <= max_requests
            };

            if !allowed {
                return KilatError::new(StatusCode::TOO_MANY_REQUESTS, "Too Many Requests")
                    .into_response();
            }
            next.run(ctx).await
        })
    })
}

/// Axum `middleware::from_fn` ergonomic builder.
pub fn from_fn<F, Fut>(f: F) -> Middleware
where
    F: Fn(Ctx, Next) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = KilatResponse> + Send + 'static,
{
    Arc::new(move |ctx, next| Box::pin(f(ctx, next)))
}

/// Bearer token authentication middleware (`Authorization: Bearer <token>`).
pub fn bearer_auth(expected_token: impl Into<String>) -> Middleware {
    let expected = expected_token.into();
    Arc::new(move |ctx: Ctx, next: Next| {
        let expected = expected.clone();
        Box::pin(async move {
            let ok = ctx
                .header("authorization")
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(|t| t == expected)
                .unwrap_or(false);
            if !ok {
                return KilatError::new(StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
            }
            next.run(ctx).await
        })
    })
}

/// Security headers middleware (tower-http / Helmet parity).
pub fn secure_headers() -> Middleware {
    Arc::new(|ctx: Ctx, next: Next| {
        Box::pin(async move {
            let mut res = next.run(ctx).await;
            let h = res.headers_mut();
            h.insert(
                HeaderName::from_static("x-content-type-options"),
                HeaderValue::from_static("nosniff"),
            );
            h.insert(
                HeaderName::from_static("x-frame-options"),
                HeaderValue::from_static("SAMEORIGIN"),
            );
            h.insert(
                HeaderName::from_static("referrer-policy"),
                HeaderValue::from_static("no-referrer"),
            );
            res
        })
    })
}

/// Set a static response header on all responses (`tower_http::set_header` parity).
pub fn set_response_header(name: HeaderName, value: HeaderValue) -> Middleware {
    Arc::new(move |ctx: Ctx, next: Next| {
        let name = name.clone();
        let value = value.clone();
        Box::pin(async move {
            let mut res = next.run(ctx).await;
            res.headers_mut().insert(name, value);
            res
        })
    })
}

/// ETag middleware using FNV-1a 64-bit weak ETag + `304 Not Modified`.
pub fn etag() -> Middleware {
    Arc::new(|ctx: Ctx, next: Next| {
        Box::pin(async move {
            if ctx.method != Method::GET && ctx.method != Method::HEAD {
                return next.run(ctx).await;
            }
            let if_none_match = ctx.header("if-none-match").map(|s| s.to_string());
            let mut res = next.run(ctx).await;
            // Compute FNV-1a hash over body bytes
            use http_body_util::BodyExt;
            let (parts, body) = res.into_parts();
            let bytes = match body.collect().await {
                Ok(c) => c.to_bytes(),
                Err(_) => bytes::Bytes::new(),
            };
            let mut hash: u64 = 0xcbf29ce484222325;
            for &b in bytes.iter() {
                hash ^= b as u64;
                hash = hash.wrapping_mul(0x100000001b3);
            }
            let tag = format!("W/\"{:016x}\"", hash);
            if if_none_match.as_deref() == Some(tag.as_str()) {
                let mut not_mod = http::Response::new(http_body_util::Full::new(bytes::Bytes::new()));
                *not_mod.status_mut() = StatusCode::NOT_MODIFIED;
                if let Ok(v) = HeaderValue::from_str(&tag) {
                    not_mod.headers_mut().insert(http::header::ETAG, v);
                }
                return not_mod;
            }
            res = http::Response::from_parts(parts, http_body_util::Full::new(bytes));
            if let Ok(v) = HeaderValue::from_str(&tag) {
                res.headers_mut().insert(http::header::ETAG, v);
            }
            res
        })
    })
}

/// Healthcheck middleware serving `/livez` and `/readyz`.
pub fn healthcheck() -> Middleware {
    Arc::new(|ctx: Ctx, next: Next| {
        Box::pin(async move {
            if ctx.method == Method::GET && (ctx.path == "/livez" || ctx.path == "/readyz") {
                return (StatusCode::OK, "ok").into_response();
            }
            next.run(ctx).await
        })
    })
}

/// HTTP Basic Authentication middleware (`Authorization: Basic <base64>`).
pub fn basic_auth(username: impl Into<String>, password: impl Into<String>) -> Middleware {
    let expected = format!("{}:{}", username.into(), password.into());
    let encoded = base64_encode(expected.as_bytes());
    let expected_header = format!("Basic {encoded}");
    Arc::new(move |mut ctx: Ctx, next: Next| {
        let expected_header = expected_header.clone();
        Box::pin(async move {
            if ctx.header("authorization") == Some(expected_header.as_str()) {
                ctx.set("auth_scheme", "basic");
                return next.run(ctx).await;
            }
            let mut res = crate::response::ProblemDetail::new(
                StatusCode::UNAUTHORIZED,
                "Unauthorized",
                "Invalid Basic credentials",
            )
            .into_response();
            res.headers_mut().insert(
                http::header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"Restricted\""),
            );
            res
        })
    })
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

/// CSRF Origin validation middleware for state-changing HTTP methods.
pub fn csrf(allowed_origin: impl Into<String>) -> Middleware {
    let allowed = allowed_origin.into();
    Arc::new(move |ctx: Ctx, next: Next| {
        let allowed = allowed.clone();
        Box::pin(async move {
            if matches!(ctx.method, Method::GET | Method::HEAD | Method::OPTIONS) {
                return next.run(ctx).await;
            }
            let ok = ctx.header("origin") == Some(allowed.as_str())
                || matches!(ctx.header("sec-fetch-site"), Some("same-origin" | "none"));
            if !ok {
                return crate::response::ProblemDetail::new(
                    StatusCode::FORBIDDEN,
                    "Forbidden",
                    "CSRF validation failed",
                )
                .into_response();
            }
            next.run(ctx).await
        })
    })
}

/// In-memory GET response cache middleware with TTL.
pub fn cache(ttl: Duration) -> Middleware {
    type CachedItem = (StatusCode, HeaderValue, bytes::Bytes, Instant);
    let store: Arc<Mutex<HashMap<String, CachedItem>>> = Arc::new(Mutex::new(HashMap::new()));

    Arc::new(move |ctx: Ctx, next: Next| {
        let store = Arc::clone(&store);
        Box::pin(async move {
            if ctx.method != Method::GET {
                return next.run(ctx).await;
            }
            let key = format!("{}?{}", ctx.path, ctx.raw_query);
            {
                let map = store.lock().unwrap();
                if let Some((status, ct, body, exp)) = map.get(&key) {
                    if Instant::now() < *exp {
                        let mut res = http::Response::new(http_body_util::Full::new(body.clone()));
                        *res.status_mut() = *status;
                        res.headers_mut().insert(http::header::CONTENT_TYPE, ct.clone());
                        res.headers_mut().insert(
                            HeaderName::from_static("x-cache"),
                            HeaderValue::from_static("HIT"),
                        );
                        return res;
                    }
                }
            }

            let res = next.run(ctx).await;
            let status = res.status();
            let ct = res
                .headers()
                .get(http::header::CONTENT_TYPE)
                .cloned()
                .unwrap_or_else(|| HeaderValue::from_static("application/octet-stream"));
            use http_body_util::BodyExt;
            let (parts, body) = res.into_parts();
            let bytes = match body.collect().await {
                Ok(c) => c.to_bytes(),
                Err(_) => bytes::Bytes::new(),
            };
            if status == StatusCode::OK {
                store
                    .lock()
                    .unwrap()
                    .insert(key, (status, ct, bytes.clone(), Instant::now() + ttl));
            }
            let mut out = http::Response::from_parts(parts, http_body_util::Full::new(bytes));
            out.headers_mut().insert(
                HeaderName::from_static("x-cache"),
                HeaderValue::from_static("MISS"),
            );
            out
        })
    })
}

/// Gzip response compression middleware using pure-Rust `flate2`.
pub fn compress(min_bytes: usize) -> Middleware {
    Arc::new(move |ctx: Ctx, next: Next| {
        Box::pin(async move {
            let wants_gzip = ctx
                .header("accept-encoding")
                .map(|v| v.contains("gzip"))
                .unwrap_or(false);
            let res = next.run(ctx).await;
            if !wants_gzip || res.headers().contains_key(http::header::CONTENT_ENCODING) {
                return res;
            }
            use http_body_util::BodyExt;
            let (mut parts, body) = res.into_parts();
            let bytes = match body.collect().await {
                Ok(c) => c.to_bytes(),
                Err(_) => bytes::Bytes::new(),
            };
            if bytes.len() < min_bytes {
                return http::Response::from_parts(parts, http_body_util::Full::new(bytes));
            }
            use std::io::Write;
            let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            if encoder.write_all(&bytes).is_ok() {
                if let Ok(compressed) = encoder.finish() {
                    parts.headers.insert(
                        http::header::CONTENT_ENCODING,
                        HeaderValue::from_static("gzip"),
                    );
                    parts.headers.insert(
                        http::header::VARY,
                        HeaderValue::from_static("Accept-Encoding"),
                    );
                    parts.headers.remove(http::header::CONTENT_LENGTH);
                    return http::Response::from_parts(
                        parts,
                        http_body_util::Full::new(bytes::Bytes::from(compressed)),
                    );
                }
            }
            http::Response::from_parts(parts, http_body_util::Full::new(bytes))
        })
    })
}

/// Panic recovery middleware (`tower_http::catch_panic` parity) returning RFC 7807 500 JSON.
pub fn catch_panic() -> Middleware {
    Arc::new(|ctx: Ctx, next: Next| {
        Box::pin(async move {
            let handle = tokio::spawn(async move { next.run(ctx).await });
            match handle.await {
                Ok(res) => res,
                Err(_) => crate::response::ProblemDetail::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Internal Server Error",
                    "Handler panicked",
                )
                .into_response(),
            }
        })
    })
}

/// Prometheus-compatible `/metrics` middleware exposing request counts & cumulative durations.
pub fn metrics() -> Middleware {
    let counts: Arc<Mutex<HashMap<(String, String, u16), (u64, f64)>>> =
        Arc::new(Mutex::new(HashMap::new()));

    Arc::new(move |ctx: Ctx, next: Next| {
        let counts = Arc::clone(&counts);
        Box::pin(async move {
            if ctx.method == Method::GET && ctx.path == "/metrics" {
                let mut out = String::from(
                    "# HELP kilat_http_requests_total Total HTTP requests processed\n# TYPE kilat_http_requests_total counter\n",
                );
                let map = counts.lock().unwrap();
                for ((method, path, status), (cnt, _)) in map.iter() {
                    out.push_str(&format!(
                        "kilat_http_requests_total{{method=\"{method}\",path=\"{path}\",status=\"{status}\"}} {cnt}\n"
                    ));
                }
                out.push_str("# HELP kilat_http_request_duration_seconds_sum Total HTTP request duration in seconds\n# TYPE kilat_http_request_duration_seconds_sum counter\n");
                for ((method, path, status), (_, dur)) in map.iter() {
                    out.push_str(&format!(
                        "kilat_http_request_duration_seconds_sum{{method=\"{method}\",path=\"{path}\",status=\"{status}\"}} {dur:.6}\n"
                    ));
                }
                let mut res = http::Response::new(http_body_util::Full::new(bytes::Bytes::from(out)));
                res.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
                );
                return res;
            }

            let method = ctx.method.to_string();
            let path = ctx.path.clone();
            let start = Instant::now();
            let res = next.run(ctx).await;
            let status = res.status().as_u16();
            let secs = start.elapsed().as_secs_f64();
            let mut map = counts.lock().unwrap();
            let entry = map.entry((method, path, status)).or_insert((0, 0.0));
            entry.0 += 1;
            entry.1 += secs;
            res
        })
    })
}
