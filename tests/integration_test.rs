use http::{HeaderMap, Method, StatusCode};
use http_body_util::BodyExt;
use kilatrs::{cors, Ctx, Kilat};
use serde_json::json;
use std::sync::Arc;

#[tokio::test]
async fn test_static_and_dynamic_routes() {
    let app = Arc::new(
        Kilat::new()
            .get("/", |c: Ctx| async move { c.text(StatusCode::OK, "Hi") })
            .get("/json", |c: Ctx| async move {
                c.json(StatusCode::OK, &json!({"message": "Hello, World!"}))
            })
            .get("/id/:id", |c: Ctx| async move {
                let id = c.param("id").unwrap_or("");
                let name = c.query("name").unwrap_or("");
                c.text(StatusCode::OK, format!("{id} {name}"))
            })
            .get("/users/[slug]", |c: Ctx| async move {
                let slug = c.param("slug").unwrap_or("");
                c.text(StatusCode::OK, format!("user:{slug}"))
            }),
    );

    // 1. Static text
    let res = app
        .handle_parts(Method::GET, "/".into(), "".into(), HeaderMap::new(), None)
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"Hi");

    // 2. Dynamic :id + query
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

    // 4. 404 Not Found
    let res = app
        .handle_parts(
            Method::GET,
            "/missing".into(),
            "".into(),
            HeaderMap::new(),
            None,
        )
        .await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_middleware_cors() {
    let app = Arc::new(
        Kilat::new()
            .use_middleware(cors())
            .get("/html", |c: Ctx| async move {
                c.html(StatusCode::OK, "<h1>KilatRS</h1>")
            }),
    );

    let res = app
        .handle_parts(Method::GET, "/html".into(), "".into(), HeaderMap::new(), None)
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers()
            .get("access-control-allow-origin")
            .unwrap()
            .to_str()
            .unwrap(),
        "*"
    );
}
