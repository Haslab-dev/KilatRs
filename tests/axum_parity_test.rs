use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use kilatrs::{
    bearer_auth, etag, from_fn, healthcheck, routing, secure_headers, AppendHeaders, Created, Ctx,
    Extension, Form, Json, NoContent, Path, Query, Redirect, Router, Sse, SseEvent,
    State,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Clone)]
struct AppCfg {
    prefix: String,
}

#[derive(Debug, Deserialize, Serialize)]
struct PageQuery {
    page: u32,
}

#[derive(Debug, Deserialize, Serialize)]
struct ItemPayload {
    title: String,
}

async fn body_str(res: kilatrs::KilatResponse) -> String {
    let b = res.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(b.to_vec()).unwrap()
}

#[tokio::test]
async fn test_axum_08_router_extractors_and_responses() {
    let app = Arc::new(
        Router::new()
            .route(
                "/items/{id}",
                routing::get(|c: Ctx| async move {
                    let Path(id) = c.extract::<Path<u64>>().unwrap();
                    let Query(q) = c.extract::<Query<PageQuery>>().unwrap();
                    let State(cfg) = c.extract::<State<AppCfg>>().unwrap();
                    let Extension(user) = c.extract::<Extension<String>>().unwrap();
                    (
                        AppendHeaders([("x-custom", "kilat")]),
                        Json(serde_json::json!({
                            "id": id,
                            "page": q.page,
                            "prefix": cfg.prefix,
                            "user": user
                        })),
                    )
                })
                .post(|mut c: Ctx| async move {
                    let Json(payload) = c.extract_body::<Json<ItemPayload>>().await.unwrap();
                    Created(Json(payload))
                }),
            )
            .route(
                "/form",
                routing::post(|mut c: Ctx| async move {
                    let Form(payload) = c.extract_body::<Form<ItemPayload>>().await.unwrap();
                    Form(payload)
                }),
            )
            .route("/redir", routing::get(|_c: Ctx| async { Redirect::to("/next") }))
            .route("/empty", routing::delete(|_c: Ctx| async { NoContent }))
            .route(
                "/sse",
                routing::get(|_c: Ctx| async {
                    Sse(vec![SseEvent::data("hello").event("msg").id("1")])
                }),
            )
            .method_not_allowed_fallback(|_c: Ctx| async {
                (StatusCode::METHOD_NOT_ALLOWED, "custom 405")
            })
            .route_layer(from_fn(|mut ctx, next| async move {
                ctx.extensions.insert::<String>("alice".to_string());
                next.run(ctx).await
            }))
            .layer(secure_headers())
            .layer(healthcheck())
            .with_state(AppCfg {
                prefix: "v1".to_string(),
            }),
    );

    // 1. GET /items/42?page=2 with extractors + AppendHeaders + route_layer Extension
    let res = app
        .oneshot(Method::GET, "/items/42?page=2", HeaderMap::new(), None)
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers().get("x-custom").unwrap(), "kilat");
    assert_eq!(res.headers().get("x-frame-options").unwrap(), "SAMEORIGIN");
    let text = body_str(res).await;
    assert!(text.contains(r#""id":42"#));
    assert!(text.contains(r#""page":2"#));
    assert!(text.contains(r#""user":"alice""#));

    // 2. POST /items/42 -> 201 Created
    let res = app
        .oneshot(
            Method::POST,
            "/items/42",
            HeaderMap::new(),
            Some(Bytes::from_static(br#"{"title":"rust"}"#)),
        )
        .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    assert!(body_str(res).await.contains(r#""title":"rust""#));

    // 3. PUT /items/42 -> 405 Method Not Allowed fallback
    let res = app
        .oneshot(Method::PUT, "/items/42", HeaderMap::new(), None)
        .await;
    assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(body_str(res).await, "custom 405");

    // 4. Form extractor & response
    let res = app
        .oneshot(
            Method::POST,
            "/form",
            HeaderMap::new(),
            Some(Bytes::from_static(b"title=kilatrs")),
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(body_str(res).await, "title=kilatrs");

    // 5. Redirect, NoContent, SSE, Healthcheck
    let r_redir = app
        .oneshot(Method::GET, "/redir", HeaderMap::new(), None)
        .await;
    assert_eq!(r_redir.status(), StatusCode::SEE_OTHER);
    assert_eq!(r_redir.headers().get("location").unwrap(), "/next");

    let r_nc = app
        .oneshot(Method::DELETE, "/empty", HeaderMap::new(), None)
        .await;
    assert_eq!(r_nc.status(), StatusCode::NO_CONTENT);

    let r_sse = app
        .oneshot(Method::GET, "/sse", HeaderMap::new(), None)
        .await;
    assert_eq!(
        r_sse.headers().get("content-type").unwrap(),
        "text/event-stream; charset=utf-8"
    );
    let sse_body = body_str(r_sse).await;
    assert!(sse_body.contains("event: msg\n"));
    assert!(sse_body.contains("data: hello\n"));

    let r_live = app
        .oneshot(Method::GET, "/livez", HeaderMap::new(), None)
        .await;
    assert_eq!(r_live.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_axum_bearer_auth_and_etag() {
    let app = Arc::new(
        Router::new()
            .route("/secret", routing::get(|_c: Ctx| async { "top-secret" }))
            .layer(etag())
            .layer(bearer_auth("s3cr3t")),
    );

    // Missing token -> 401
    let r1 = app
        .oneshot(Method::GET, "/secret", HeaderMap::new(), None)
        .await;
    assert_eq!(r1.status(), StatusCode::UNAUTHORIZED);

    // Valid token -> 200 + ETag
    let mut hdrs = HeaderMap::new();
    hdrs.insert("authorization", HeaderValue::from_static("Bearer s3cr3t"));
    let r2 = app.oneshot(Method::GET, "/secret", hdrs.clone(), None).await;
    assert_eq!(r2.status(), StatusCode::OK);
    let tag = r2.headers().get("etag").unwrap().clone();

    // If-None-Match -> 304 Not Modified
    hdrs.insert("if-none-match", tag);
    let r3 = app.oneshot(Method::GET, "/secret", hdrs, None).await;
    assert_eq!(r3.status(), StatusCode::NOT_MODIFIED);
}

#[tokio::test]
async fn test_spa_dir_fallback() {
    let dir = std::env::temp_dir().join("kilatrs_spa_test");
    let _ = std::fs::create_dir_all(&dir);
    std::fs::write(dir.join("index.html"), "<html><body>SPA Admin</body></html>").unwrap();
    std::fs::write(dir.join("app.js"), "console.log('ok')").unwrap();

    let app = Arc::new(Router::new().spa_dir("/admin", &dir));

    // Exact prefix /admin -> index.html
    let r1 = app.oneshot(Method::GET, "/admin", HeaderMap::new(), None).await;
    assert_eq!(r1.status(), StatusCode::OK);
    assert!(body_str(r1).await.contains("SPA Admin"));

    // Existing asset /admin/app.js -> app.js
    let r2 = app.oneshot(Method::GET, "/admin/app.js", HeaderMap::new(), None).await;
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(body_str(r2).await, "console.log('ok')");

    // Deep client-side SPA route /admin/posts/edit -> index.html fallback
    let r3 = app
        .oneshot(Method::GET, "/admin/posts/edit", HeaderMap::new(), None)
        .await;
    assert_eq!(r3.status(), StatusCode::OK);
    assert!(body_str(r3).await.contains("SPA Admin"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_kilatrs_v012_full_parity() {
    use kilatrs::{basic_auth, cache, catch_panic, compress, csrf, metrics, ProblemDetail};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    let app = Arc::new(
        Router::new()
            .route("/problem", routing::get(|_c: Ctx| async {
                ProblemDetail::new(StatusCode::UNPROCESSABLE_ENTITY, "Validation Error", "bad field")
                    .with_instance("/problem")
            }))
            .route("/panic", routing::get(|_c: Ctx| async {
                if true {
                    panic!("boom");
                }
                ""
            }))
            .route("/big", routing::get(move |_c: Ctx| {
                let h = Arc::clone(&hits_clone);
                async move {
                    let n = h.fetch_add(1, Ordering::Relaxed) + 1;
                    format!("hello kilatrs {n} {}", "x".repeat(120))
                }
            }))
            .route("/mutate", routing::post(|_c: Ctx| async { "mutated" }))
            .swagger("KilatRS API", "0.1.2")
            .layer(metrics())
            .layer(catch_panic())
            .layer(compress(32))
            .layer(cache(Duration::from_secs(10)))
            .layer(csrf("https://trusted.test")),
    );

    // 1. RFC 7807 ProblemDetail
    let rp = app.oneshot(Method::GET, "/problem", HeaderMap::new(), None).await;
    assert_eq!(rp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(rp.headers().get("content-type").unwrap(), "application/problem+json");
    assert!(body_str(rp).await.contains("bad field"));

    // 2. catch_panic -> 500 RFC 7807
    let rpan = app.oneshot(Method::GET, "/panic", HeaderMap::new(), None).await;
    assert_eq!(rpan.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(rpan.headers().get("content-type").unwrap(), "application/problem+json");

    // 3. compress + cache
    let mut gz_hdrs = HeaderMap::new();
    gz_hdrs.insert("accept-encoding", HeaderValue::from_static("gzip"));
    let rc1 = app.oneshot(Method::GET, "/big", gz_hdrs.clone(), None).await;
    assert_eq!(rc1.headers().get("content-encoding").unwrap(), "gzip");
    assert_eq!(rc1.headers().get("x-cache").unwrap(), "MISS");
    let rc2 = app.oneshot(Method::GET, "/big", HeaderMap::new(), None).await;
    assert_eq!(rc2.headers().get("x-cache").unwrap(), "HIT");
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    // 4. CSRF
    let r_csrf_bad = app.oneshot(Method::POST, "/mutate", HeaderMap::new(), None).await;
    assert_eq!(r_csrf_bad.status(), StatusCode::FORBIDDEN);
    let mut csrf_ok = HeaderMap::new();
    csrf_ok.insert("origin", HeaderValue::from_static("https://trusted.test"));
    let r_csrf_ok = app.oneshot(Method::POST, "/mutate", csrf_ok, None).await;
    assert_eq!(r_csrf_ok.status(), StatusCode::OK);

    // 5. OpenAPI /openapi.json & /docs + Prometheus /metrics
    let r_oa = app.oneshot(Method::GET, "/openapi.json", HeaderMap::new(), None).await;
    assert_eq!(r_oa.status(), StatusCode::OK);
    assert!(body_str(r_oa).await.contains("/problem"));

    let r_met = app.oneshot(Method::GET, "/metrics", HeaderMap::new(), None).await;
    assert_eq!(r_met.status(), StatusCode::OK);
    assert!(body_str(r_met).await.contains("kilat_http_requests_total"));

    // 6. BasicAuth
    let auth_app = Arc::new(
        Router::new()
            .route("/priv", routing::get(|_c: Ctx| async { "ok" }))
            .layer(basic_auth("admin", "pw")),
    );
    assert_eq!(
        auth_app.oneshot(Method::GET, "/priv", HeaderMap::new(), None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let mut ah = HeaderMap::new();
    ah.insert("authorization", HeaderValue::from_static("Basic YWRtaW46cHc="));
    assert_eq!(
        auth_app.oneshot(Method::GET, "/priv", ah, None).await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn test_kilatrs_v020_polyglot_resilience_and_range() {
    use kilatrs::{
        concurrency_limiter, deprecation, idempotency, structured_logger, trace_context,
        CircuitBreaker, IntoResponse, ProblemDetail,
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    let logs = Arc::new(Mutex::new(Vec::<String>::new()));
    let logs_cb = Arc::clone(&logs);
    let order_hits = Arc::new(AtomicUsize::new(0));
    let order_hits_c = Arc::clone(&order_hits);
    let fail_upstream = Arc::new(AtomicBool::new(true));
    let fail_c = Arc::clone(&fail_upstream);
    let cb = CircuitBreaker::new(2, Duration::from_millis(40));

    let dir = std::env::temp_dir().join("kilatrs_range_test");
    let _ = std::fs::create_dir_all(&dir);
    std::fs::write(dir.join("data.txt"), b"0123456789abcdef").unwrap();

    let app = Arc::new(
        Router::new()
            .route("/v1/old", routing::get(|_c: Ctx| async { "legacy" }))
            .route("/orders", routing::post(move |_c: Ctx| {
                let hits = Arc::clone(&order_hits_c);
                async move {
                    let n = hits.fetch_add(1, Ordering::Relaxed) + 1;
                    Created(Json(serde_json::json!({ "order": n })))
                }
            }))
            .route("/upstream", routing::get(move |_c: Ctx| {
                let fail = Arc::clone(&fail_c);
                async move {
                    if fail.load(Ordering::Relaxed) {
                        ProblemDetail::new(StatusCode::BAD_GATEWAY, "Bad Gateway", "down").into_response()
                    } else {
                        "up".into_response()
                    }
                }
            }))
            .static_dir("/files", &dir)
            .layer(trace_context())
            .layer(structured_logger(Some(Arc::new(move |line| {
                logs_cb.lock().unwrap().push(line);
            }))))
            .layer(concurrency_limiter(10, 2))
            .layer(idempotency(Duration::from_secs(60)))
            .layer(deprecation("Fri, 01 Jan 2027 00:00:00 GMT", Some("/v2/new")))
            .layer(cb.middleware()),
    );

    // 1. W3C Trace Context + PII-redacted JSON log + RFC 8594 Deprecation/Sunset
    let mut h = HeaderMap::new();
    h.insert("traceparent", HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"));
    h.insert("authorization", HeaderValue::from_static("Bearer top-secret-xyz"));
    let r1 = app.oneshot(Method::GET, "/v1/old", h, None).await;
    assert_eq!(r1.status(), StatusCode::OK);
    assert!(r1.headers().get("traceparent").unwrap().to_str().unwrap().starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"));
    assert_eq!(r1.headers().get("deprecation").unwrap(), "true");
    assert!(r1.headers().get("sunset").unwrap().to_str().unwrap().contains("2027"));
    let captured = logs.lock().unwrap().join("\n");
    assert!(!captured.contains("top-secret-xyz"));
    assert!(captured.contains("[REDACTED]"));

    // 2. Idempotency-Key replay
    let mut ih = HeaderMap::new();
    ih.insert("idempotency-key", HeaderValue::from_static("ord-77"));
    let ro1 = app.oneshot(Method::POST, "/orders", ih.clone(), None).await;
    assert_eq!(ro1.status(), StatusCode::CREATED);
    let ro2 = app.oneshot(Method::POST, "/orders", ih, None).await;
    assert_eq!(ro2.headers().get("idempotency-replayed").unwrap(), "true");
    assert_eq!(order_hits.load(Ordering::Relaxed), 1);

    // 3. Byte-Range 206 Partial Content
    let mut rh = HeaderMap::new();
    rh.insert("range", HeaderValue::from_static("bytes=0-3"));
    let rr = app.oneshot(Method::GET, "/files/data.txt", rh, None).await;
    assert_eq!(rr.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(rr.headers().get("content-range").unwrap(), "bytes 0-3/16");
    assert_eq!(body_str(rr).await, "0123");

    // 4. Circuit Breaker opens after 2 failures -> 503, then recovers
    let _ = app.oneshot(Method::GET, "/upstream", HeaderMap::new(), None).await;
    let _ = app.oneshot(Method::GET, "/upstream", HeaderMap::new(), None).await;
    let ropen = app.oneshot(Method::GET, "/upstream", HeaderMap::new(), None).await;
    assert_eq!(ropen.status(), StatusCode::SERVICE_UNAVAILABLE);
    tokio::time::sleep(Duration::from_millis(50)).await;
    fail_upstream.store(false, Ordering::Relaxed);
    let rrec = app.oneshot(Method::GET, "/upstream", HeaderMap::new(), None).await;
    assert_eq!(rrec.status(), StatusCode::OK);

    let _ = std::fs::remove_dir_all(&dir);
}
