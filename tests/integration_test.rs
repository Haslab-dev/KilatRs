use http::{HeaderMap, Method, StatusCode};
use http_body_util::BodyExt;
use kilatrs::{
    cors, rate_limit, request_id, timeout, Ctx, Html, Json, Kilat, KilatError,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone)]
struct AppState {
    hits: Arc<AtomicUsize>,
}

#[derive(Deserialize)]
struct SearchQuery {
    q: String,
    limit: Option<usize>,
}

#[derive(Serialize, Deserialize)]
struct ItemOut {
    id: u64,
    query: String,
    limit: usize,
    hits: usize,
}

#[tokio::test]
async fn test_static_dynamic_and_axum_syntax() {
    let app = Arc::new(
        Kilat::new()
            .get("/", |_c: Ctx| async move { "Hi" })
            .get("/json", |_c: Ctx| async move {
                Json(json!({"message": "Hello, World!"}))
            })
            .get("/id/{id}", |c: Ctx| async move {
                let id = c.param("id").unwrap_or("");
                let name = c.query("name").unwrap_or("");
                format!("{id} {name}")
            })
            .get("/users/[slug]", |c: Ctx| async move {
                let slug = c.param("slug").unwrap_or("");
                format!("user:{slug}")
            })
            .get("/files/{*filepath}", |c: Ctx| async move {
                let fp = c.param("filepath").unwrap_or("");
                format!("file:{fp}")
            }),
    );

    // 1. Static text via IntoResponse
    let res = app
        .handle_parts(Method::GET, "/".into(), "".into(), HeaderMap::new(), None)
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"Hi");

    // 2. Axum {id} + query
    let res = app
        .handle_parts(
            Method::GET,
            "/id/123".into(),
            "name=kilat".into(),
            HeaderMap::new(),
            None,
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"123 kilat");

    // 3. Bracket syntax [slug]
    let res = app
        .handle_parts(
            Method::GET,
            "/users/hasdev".into(),
            "".into(),
            HeaderMap::new(),
            None,
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"user:hasdev");

    // 4. Wildcard {*filepath}
    let res = app
        .handle_parts(
            Method::GET,
            "/files/docs/readme.md".into(),
            "".into(),
            HeaderMap::new(),
            None,
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"file:docs/readme.md");
}

#[tokio::test]
async fn test_axum_parity_state_nest_merge_extractors() {
    let state = AppState {
        hits: Arc::new(AtomicUsize::new(0)),
    };

    let v1 = Kilat::new().get("/items/{id}", |c: Ctx| async move {
        let id: u64 = c.param_parse("id")?;
        let q: SearchQuery = c.query_as()?;
        let st = c
            .state::<AppState>()
            .ok_or_else(|| KilatError::internal("missing state"))?;
        let hits = st.hits.fetch_add(1, Ordering::SeqCst) + 1;
        Ok::<_, KilatError>((
            StatusCode::CREATED,
            Json(ItemOut {
                id,
                query: q.q,
                limit: q.limit.unwrap_or(10),
                hits,
            }),
        ))
    });

    let extra = Kilat::new().get("/health", |_c: Ctx| async move {
        Html("<h1>OK</h1>")
    });

    let app = Arc::new(
        Kilat::new()
            .with_state(state)
            .nest("/api/v1", v1)
            .merge(extra)
            .fallback(|_c: Ctx| async move { (StatusCode::NOT_FOUND, "custom 404") }),
    );

    // 1. Nested route + State + param_parse + query_as + IntoResponse tuple
    let res = app
        .handle_parts(
            Method::GET,
            "/api/v1/items/77".into(),
            "q=rust&limit=5".into(),
            HeaderMap::new(),
            None,
        )
        .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    let parsed: ItemOut = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed.id, 77);
    assert_eq!(parsed.query, "rust");
    assert_eq!(parsed.limit, 5);
    assert_eq!(parsed.hits, 1);

    // 2. Merged route returning Html
    let res = app
        .handle_parts(
            Method::GET,
            "/health".into(),
            "".into(),
            HeaderMap::new(),
            None,
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers().get("content-type").unwrap().to_str().unwrap(),
        "text/html; charset=utf-8"
    );

    // 3. Custom fallback
    let res = app
        .handle_parts(
            Method::GET,
            "/unknown".into(),
            "".into(),
            HeaderMap::new(),
            None,
        )
        .await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"custom 404");
}

#[tokio::test]
async fn test_production_middlewares() {
    let app = Arc::new(
        Kilat::new()
            .use_middleware(cors())
            .use_middleware(request_id())
            .use_middleware(rate_limit(2, Duration::from_secs(60)))
            .use_middleware(timeout(Duration::from_millis(50)))
            .get("/fast", |_c: Ctx| async move { "ok" })
            .get("/slow", |_c: Ctx| async move {
                tokio::time::sleep(Duration::from_millis(120)).await;
                "too late"
            }),
    );

    // 1. Fast request gets X-Request-ID and CORS
    let res = app
        .handle_parts(Method::GET, "/fast".into(), "".into(), HeaderMap::new(), None)
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers().get("x-request-id").is_some());
    assert_eq!(
        res.headers()
            .get("access-control-allow-origin")
            .unwrap()
            .to_str()
            .unwrap(),
        "*"
    );

    // 2. Slow request hits timeout (408)
    let res = app
        .handle_parts(Method::GET, "/slow".into(), "".into(), HeaderMap::new(), None)
        .await;
    assert_eq!(res.status(), StatusCode::REQUEST_TIMEOUT);

    // 3. 3rd request hits rate_limit (429)
    let res = app
        .handle_parts(Method::GET, "/fast".into(), "".into(), HeaderMap::new(), None)
        .await;
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
}
