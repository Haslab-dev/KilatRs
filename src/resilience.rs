use crate::context::Ctx;
use crate::middleware::{Middleware, Next};
use crate::response::{IntoResponse, ProblemDetail};
use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, StatusCode};
use http_body_util::{BodyExt, Full};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static SPAN_SEQ: AtomicU64 = AtomicU64::new(1);

fn gen_hex_64() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let seq = SPAN_SEQ.fetch_add(1, Ordering::Relaxed);
    let mixed = nanos ^ seq.wrapping_mul(0x9e3779b97f4a7c15);
    format!("{:016x}", if mixed == 0 { 1 } else { mixed })
}

fn gen_hex_128() -> String {
    format!("{}{}", gen_hex_64(), gen_hex_64())
}

fn is_valid_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && s.bytes().any(|b| b != b'0')
}

/// 1. W3C Trace Context middleware (`traceparent` / `tracestate`) for polyglot microservices.
pub fn trace_context() -> Middleware {
    Arc::new(|mut ctx: Ctx, next: Next| {
        Box::pin(async move {
            let incoming = ctx.header("traceparent").unwrap_or("").trim().to_string();
            let parts: Vec<&str> = incoming.split('-').collect();
            let (trace_id, parent_id, flags) = if parts.len() == 4
                && parts[0] == "00"
                && is_valid_hex(parts[1], 32)
                && is_valid_hex(parts[2], 16)
                && parts[3].len() == 2
            {
                (parts[1].to_string(), parts[2].to_string(), parts[3].to_string())
            } else {
                (gen_hex_128(), String::new(), "01".to_string())
            };

            let span_id = gen_hex_64();
            let out_tp = format!("00-{trace_id}-{span_id}-{flags}");
            let tracestate = ctx.header("tracestate").map(|s| s.to_string());

            ctx.set("trace_id", trace_id);
            ctx.set("span_id", span_id);
            if !parent_id.is_empty() {
                ctx.set("parent_span_id", parent_id);
            }
            ctx.set("traceparent", out_tp.clone());

            let mut res = next.run(ctx).await;
            if let Ok(v) = HeaderValue::from_str(&out_tp) {
                res.headers_mut()
                    .insert(HeaderName::from_static("traceparent"), v);
            }
            if let Some(ts) = tracestate {
                if let Ok(v) = HeaderValue::from_str(&ts) {
                    res.headers_mut()
                        .insert(HeaderName::from_static("tracestate"), v);
                }
            }
            res
        })
    })
}

/// 2. Structured JSON logger with automatic PII redaction (`authorization`, `cookie`, `x-api-key`, `token`, etc.).
pub fn structured_logger(sink: Option<Arc<dyn Fn(String) + Send + Sync>>) -> Middleware {
    Arc::new(move |ctx: Ctx, next: Next| {
        let sink = sink.clone();
        Box::pin(async move {
            let method = ctx.method.to_string();
            let path = ctx.path.clone();
            let trace_id = ctx.get("trace_id").map(|s| s.to_string());
            let span_id = ctx.get("span_id").map(|s| s.to_string());
            let req_id = ctx.get("request_id").map(|s| s.to_string());

            let mut hdrs = serde_json::Map::new();
            for (k, v) in ctx.headers.iter() {
                let kl = k.as_str().to_lowercase();
                let is_sensitive = matches!(
                    kl.as_str(),
                    "authorization" | "cookie" | "set-cookie" | "x-api-key" | "password" | "token" | "secret"
                );
                let val = if is_sensitive {
                    "[REDACTED]".to_string()
                } else {
                    v.to_str().unwrap_or("").to_string()
                };
                hdrs.insert(kl, serde_json::Value::String(val));
            }

            let start = Instant::now();
            let res = next.run(ctx).await;
            let dur_ms = start.elapsed().as_secs_f64() * 1000.0;

            let line = serde_json::json!({
                "level": if res.status().as_u16() >= 500 { "error" } else { "info" },
                "method": method,
                "path": path,
                "status": res.status().as_u16(),
                "duration_ms": (dur_ms * 100.0).round() / 100.0,
                "trace_id": trace_id,
                "span_id": span_id,
                "request_id": req_id,
                "headers": hdrs,
            })
            .to_string();

            if let Some(cb) = &sink {
                cb(line);
            } else {
                println!("{line}");
            }
            res
        })
    })
}

/// 3. Idempotency-Key middleware for POST/PUT/PATCH mutations.
pub fn idempotency(ttl: Duration) -> Middleware {
    type IdempItem = (StatusCode, HeaderValue, Bytes, Instant);
    let store: Arc<Mutex<HashMap<String, IdempItem>>> = Arc::new(Mutex::new(HashMap::new()));

    Arc::new(move |ctx: Ctx, next: Next| {
        let store = Arc::clone(&store);
        Box::pin(async move {
            if !matches!(ctx.method, Method::POST | Method::PUT | Method::PATCH) {
                return next.run(ctx).await;
            }
            let Some(key) = ctx.header("idempotency-key").map(|s| s.trim().to_string()) else {
                return next.run(ctx).await;
            };
            if key.is_empty() {
                return next.run(ctx).await;
            }
            let cache_key = format!("{}:{}:{}", ctx.method, ctx.path, key);

            {
                let map = store.lock().unwrap();
                if let Some((status, ct, body, exp)) = map.get(&cache_key) {
                    if Instant::now() < *exp {
                        let mut res = http::Response::new(Full::new(body.clone()));
                        *res.status_mut() = *status;
                        res.headers_mut().insert(http::header::CONTENT_TYPE, ct.clone());
                        res.headers_mut().insert(
                            HeaderName::from_static("idempotency-replayed"),
                            HeaderValue::from_static("true"),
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
                .unwrap_or_else(|| HeaderValue::from_static("application/json"));
            let (parts, body) = res.into_parts();
            let bytes = match body.collect().await {
                Ok(c) => c.to_bytes(),
                Err(_) => Bytes::new(),
            };
            store
                .lock()
                .unwrap()
                .insert(cache_key, (status, ct, bytes.clone(), Instant::now() + ttl));
            http::Response::from_parts(parts, Full::new(bytes))
        })
    })
}

/// 4. Concurrency Limiter (Load Shedding) -> RFC 7807 503 + Retry-After.
pub fn concurrency_limiter(max_in_flight: usize, retry_after_secs: u64) -> Middleware {
    let in_flight = Arc::new(AtomicUsize::new(0));
    let retry_hdr = HeaderValue::from_str(&retry_after_secs.max(1).to_string())
        .unwrap_or_else(|_| HeaderValue::from_static("1"));

    Arc::new(move |ctx: Ctx, next: Next| {
        let in_flight = Arc::clone(&in_flight);
        let retry_hdr = retry_hdr.clone();
        Box::pin(async move {
            let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            if cur > max_in_flight {
                in_flight.fetch_sub(1, Ordering::SeqCst);
                let mut res = ProblemDetail::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Service Unavailable",
                    "Server concurrency limit reached; please retry",
                )
                .into_response();
                res.headers_mut().insert(http::header::RETRY_AFTER, retry_hdr);
                return res;
            }
            let res = next.run(ctx).await;
            in_flight.fetch_sub(1, Ordering::SeqCst);
            res
        })
    })
}

/// 5. Circuit Breaker for protecting unstable upstream calls.
#[derive(Clone)]
pub struct CircuitBreaker {
    inner: Arc<Mutex<CbInner>>,
    failure_threshold: usize,
    reset_timeout: Duration,
}

struct CbInner {
    failures: usize,
    opened_at: Option<Instant>,
}

impl CircuitBreaker {
    pub fn new(failure_threshold: usize, reset_timeout: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(CbInner {
                failures: 0,
                opened_at: None,
            })),
            failure_threshold: failure_threshold.max(1),
            reset_timeout,
        }
    }

    pub fn middleware(&self) -> Middleware {
        let cb = self.clone();
        Arc::new(move |ctx: Ctx, next: Next| {
            let cb = cb.clone();
            Box::pin(async move {
                {
                    let inner = cb.inner.lock().unwrap();
                    if let Some(opened) = inner.opened_at {
                        if opened.elapsed() < cb.reset_timeout {
                            return ProblemDetail::new(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "Service Unavailable",
                                "Circuit breaker is open",
                            )
                            .into_response();
                        }
                    }
                }

                let res = next.run(ctx).await;
                let mut inner = cb.inner.lock().unwrap();
                if res.status().as_u16() >= 500 {
                    inner.failures += 1;
                    if inner.failures >= cb.failure_threshold {
                        inner.opened_at = Some(Instant::now());
                    }
                } else {
                    inner.failures = 0;
                    inner.opened_at = None;
                }
                res
            })
        })
    }
}

/// 6. RFC 8594 Deprecation & Sunset headers middleware.
pub fn deprecation(sunset_http_date: impl Into<String>, successor_link: Option<&str>) -> Middleware {
    let sunset = HeaderValue::from_str(&sunset_http_date.into()).ok();
    let link = successor_link
        .and_then(|u| HeaderValue::from_str(&format!("<{u}>; rel=\"successor-version\"")).ok());

    Arc::new(move |ctx: Ctx, next: Next| {
        let sunset = sunset.clone();
        let link = link.clone();
        Box::pin(async move {
            let mut res = next.run(ctx).await;
            let h = res.headers_mut();
            h.insert(
                HeaderName::from_static("deprecation"),
                HeaderValue::from_static("true"),
            );
            if let Some(s) = sunset {
                h.insert(HeaderName::from_static("sunset"), s);
            }
            if let Some(l) = link {
                h.insert(http::header::LINK, l);
            }
            res
        })
    })
}
