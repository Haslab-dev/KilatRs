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
