use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use kilatrs::{
    bind_model, method_override, signed_middleware, Ctx, Dialect, Kilat, KilatDB,
    KilatResponse, KilatView, ResourceController, RouteBuilder, SqlValue,
};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

async fn body_string(res: KilatResponse) -> String {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8_lossy(&bytes).to_string()
}

struct PostController;

impl ResourceController for PostController {
    fn index(&self, c: Ctx) -> kilatrs::router::BoxFuture<'static, KilatResponse> {
        Box::pin(async move { c.text(StatusCode::OK, "posts:index") })
    }
    fn create(&self, c: Ctx) -> kilatrs::router::BoxFuture<'static, KilatResponse> {
        Box::pin(async move { c.text(StatusCode::OK, "posts:create") })
    }
    fn store(&self, c: Ctx) -> kilatrs::router::BoxFuture<'static, KilatResponse> {
        Box::pin(async move { c.text(StatusCode::CREATED, "posts:store") })
    }
    fn show(&self, c: Ctx) -> kilatrs::router::BoxFuture<'static, KilatResponse> {
        Box::pin(async move {
            let id = c.param("id").unwrap_or("");
            c.text(StatusCode::OK, format!("posts:show:{id}"))
        })
    }
    fn edit(&self, c: Ctx) -> kilatrs::router::BoxFuture<'static, KilatResponse> {
        Box::pin(async move {
            let id = c.param("id").unwrap_or("");
            c.text(StatusCode::OK, format!("posts:edit:{id}"))
        })
    }
    fn update(&self, c: Ctx) -> kilatrs::router::BoxFuture<'static, KilatResponse> {
        Box::pin(async move {
            let id = c.param("id").unwrap_or("");
            c.text(StatusCode::OK, format!("posts:update:{id}"))
        })
    }
    fn destroy(&self, c: Ctx) -> kilatrs::router::BoxFuture<'static, KilatResponse> {
        Box::pin(async move {
            let id = c.param("id").unwrap_or("");
            c.text(StatusCode::OK, format!("posts:destroy:{id}"))
        })
    }
}

#[tokio::test]
async fn test_named_routes_urls_and_signed_middleware() {
    let secret = "super-secret-signing-key";
    let app = Arc::new(
        Kilat::new()
            .route_named("GET", "/users/:id", "users.show", |c: Ctx| async move {
                let id = c.param("id").unwrap_or("");
                c.text(StatusCode::OK, format!("user:{id}"))
            })
            .route_builder("GET", "/verify/:id", |c: Ctx| async move {
                let id = c.param("id").unwrap_or("");
                c.text(StatusCode::OK, format!("verified:{id}"))
            })
            .name("verify")
            .where_number("id")
            .done()
            .route_layer(signed_middleware(secret)),
    );

    // Extra params sorted alphabetically in query string
    let generated = app
        .url("users.show", &[("id", "42"), ("tab", "posts"), ("filter", "active")])
        .unwrap();
    assert_eq!(generated, "/users/42?filter=active&tab=posts");

    // Signed URL verification passes
    let signed = app
        .signed_url("verify", &[("id", "7"), ("ref", "email")], 60, secret)
        .unwrap();
    let res = app.oneshot(Method::GET, &signed, HeaderMap::new(), None).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(body_string(res).await, "verified:7");

    // Tampered signature returns RFC 7807 403
    let tampered = format!("{signed}00");
    let res = app.oneshot(Method::GET, &tampered, HeaderMap::new(), None).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        res.headers().get(http::header::CONTENT_TYPE).unwrap(),
        "application/problem+json"
    );

    // Missing signature returns 403
    let res = app
        .oneshot(Method::GET, "/verify/7", HeaderMap::new(), None)
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // Expired signed URL returns 403
    let expired_uri = "/verify/7?expires=1&signature=deadbeef";
    let res = app
        .oneshot(Method::GET, expired_uri, HeaderMap::new(), None)
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_parameter_constraints_and_optional_params() {
    let app = Arc::new(
        Kilat::new()
            .get("/items/:id", |c: Ctx| async move {
                c.text(StatusCode::OK, format!("num:{}", c.param("id").unwrap_or("")))
            })
            .name("items.num")
            .where_number("id")
            .get("/items/:slug", |c: Ctx| async move {
                c.text(
                    StatusCode::OK,
                    format!("alpha:{}", c.param("slug").unwrap_or("")),
                )
            })
            .name("items.alpha")
            .where_alpha("slug")
            .get("/uuids/:id", |c: Ctx| async move {
                c.text(StatusCode::OK, format!("uuid:{}", c.param("id").unwrap_or("")))
            })
            .where_uuid("id")
            .get("/status/:kind", |c: Ctx| async move {
                c.text(
                    StatusCode::OK,
                    format!("kind:{}", c.param("kind").unwrap_or("")),
                )
            })
            .where_in("kind", &["open", "closed"])
            .get("/codes/:code", |c: Ctx| async move {
                c.text(
                    StatusCode::OK,
                    format!("code:{}", c.param("code").unwrap_or("")),
                )
            })
            .where_regex("code", r"^[A-Z]{2}\d{3}$")
            .get("/users/{id?}", |c: Ctx| async move {
                let id = c.param("id").unwrap_or("all");
                c.text(StatusCode::OK, format!("users:{id}"))
            })
            .name("users.opt")
            .add_route(
                RouteBuilder::new("GET", "/archive/:year?", |c: Ctx| async move {
                    let y = c.param("year").unwrap_or("latest");
                    c.text(StatusCode::OK, format!("archive:{y}"))
                })
                .name("archive"),
            ),
    );

    // Number vs Alpha constraint disambiguation + 404 on invalid
    let r1 = app.oneshot(Method::GET, "/items/123", HeaderMap::new(), None).await;
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(body_string(r1).await, "num:123");

    let r2 = app.oneshot(Method::GET, "/items/books", HeaderMap::new(), None).await;
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(body_string(r2).await, "alpha:books");

    let r3 = app.oneshot(Method::GET, "/items/a1b2", HeaderMap::new(), None).await;
    assert_eq!(r3.status(), StatusCode::NOT_FOUND);

    // UUID constraint
    let valid_uuid = "/uuids/550e8400-e29b-41d4-a716-446655440000";
    assert_eq!(
        app.oneshot(Method::GET, valid_uuid, HeaderMap::new(), None)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.oneshot(Method::GET, "/uuids/not-a-uuid", HeaderMap::new(), None)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );

    // where_in constraint
    assert_eq!(
        app.oneshot(Method::GET, "/status/open", HeaderMap::new(), None)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.oneshot(Method::GET, "/status/pending", HeaderMap::new(), None)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );

    // where_regex constraint
    assert_eq!(
        app.oneshot(Method::GET, "/codes/AB123", HeaderMap::new(), None)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.oneshot(Method::GET, "/codes/ab123", HeaderMap::new(), None)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );

    // Optional params: /users/{id?} and /archive/:year?
    let u_all = app.oneshot(Method::GET, "/users", HeaderMap::new(), None).await;
    assert_eq!(u_all.status(), StatusCode::OK);
    assert_eq!(body_string(u_all).await, "users:all");

    let u_one = app.oneshot(Method::GET, "/users/99", HeaderMap::new(), None).await;
    assert_eq!(u_one.status(), StatusCode::OK);
    assert_eq!(body_string(u_one).await, "users:99");

    assert_eq!(app.url("users.opt", &[]).unwrap(), "/users");
    assert_eq!(app.url("users.opt", &[("id", "99")]).unwrap(), "/users/99");
    assert_eq!(app.url("archive", &[]).unwrap(), "/archive");
    assert_eq!(app.url("archive", &[("year", "2026")]).unwrap(), "/archive/2026");
}

#[tokio::test]
async fn test_resource_domain_method_override_redirect_and_routes_inspection() {
    let tenant_router = Kilat::new()
        .get("/dashboard", |c: Ctx| async move {
            let t1 = c.domain_param("tenant").unwrap_or("");
            let t2 = c.param("tenant").unwrap_or("");
            assert_eq!(t1, t2);
            c.text(StatusCode::OK, format!("tenant:{t1}"))
        })
        .name("tenant.dashboard");

    let app = Arc::new(
        Kilat::new()
            .use_middleware(method_override())
            .resource("/posts", PostController)
            .api_resource("/api/notes", PostController)
            .domain("{tenant}.example.com", tenant_router)
            .redirect("/old-home", "/new-home", StatusCode::MOVED_PERMANENTLY),
    );

    // Resource routes (7 actions)
    assert_eq!(
        body_string(app.oneshot(Method::GET, "/posts", HeaderMap::new(), None).await).await,
        "posts:index"
    );
    assert_eq!(
        body_string(app.oneshot(Method::GET, "/posts/create", HeaderMap::new(), None).await).await,
        "posts:create"
    );
    assert_eq!(
        app.oneshot(Method::POST, "/posts", HeaderMap::new(), None)
            .await
            .status(),
        StatusCode::CREATED
    );
    assert_eq!(
        body_string(app.oneshot(Method::GET, "/posts/10", HeaderMap::new(), None).await).await,
        "posts:show:10"
    );
    assert_eq!(
        body_string(app.oneshot(Method::GET, "/posts/10/edit", HeaderMap::new(), None).await).await,
        "posts:edit:10"
    );

    // API resource excludes create/edit
    assert_eq!(
        app.oneshot(Method::GET, "/api/notes/create", HeaderMap::new(), None)
            .await
            .status(),
        StatusCode::OK // Note: matches /api/notes/:id with id="create" unless constrained, which is standard REST!
    );
    assert_eq!(
        app.oneshot(Method::GET, "/api/notes/5/edit", HeaderMap::new(), None)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );

    // MethodOverride via X-HTTP-Method-Override header
    let mut hdrs = HeaderMap::new();
    hdrs.insert("X-HTTP-Method-Override", HeaderValue::from_static("DELETE"));
    let del_res = app.oneshot(Method::POST, "/posts/10", hdrs, None).await;
    assert_eq!(del_res.status(), StatusCode::OK);
    assert_eq!(body_string(del_res).await, "posts:destroy:10");

    // MethodOverride via _method form field
    let mut form_hdrs = HeaderMap::new();
    form_hdrs.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    let put_res = app
        .oneshot(
            Method::POST,
            "/posts/15",
            form_hdrs,
            Some(Bytes::from_static(b"_method=PUT&title=hello")),
        )
        .await;
    assert_eq!(put_res.status(), StatusCode::OK);
    assert_eq!(body_string(put_res).await, "posts:update:15");

    // Domain routing
    let mut host_hdrs = HeaderMap::new();
    host_hdrs.insert(http::header::HOST, HeaderValue::from_static("acme.example.com:8080"));
    let dom_res = app.oneshot(Method::GET, "/dashboard", host_hdrs, None).await;
    assert_eq!(dom_res.status(), StatusCode::OK);
    assert_eq!(body_string(dom_res).await, "tenant:acme");

    // Non-matching domain returns 404
    let mut bad_host = HeaderMap::new();
    bad_host.insert(http::header::HOST, HeaderValue::from_static("other.test.org"));
    assert_eq!(
        app.oneshot(Method::GET, "/dashboard", bad_host, None).await.status(),
        StatusCode::NOT_FOUND
    );

    // Redirect route
    let redir = app.oneshot(Method::GET, "/old-home", HeaderMap::new(), None).await;
    assert_eq!(redir.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(redir.headers().get(http::header::LOCATION).unwrap(), "/new-home");

    // Route inspection
    let routes = app.routes();
    assert!(routes.iter().any(|r| r.name.as_deref() == Some("posts.index")));
    assert!(routes.iter().any(|r| r.name.as_deref() == Some("api.notes.destroy")));
    assert!(routes
        .iter()
        .any(|r| r.name.as_deref() == Some("tenant.dashboard") && r.domain.as_deref() == Some("{tenant}.example.com")));
}

#[tokio::test]
async fn test_bind_model_200_and_404() {
    let db = KilatDB::in_memory(Dialect::Sqlite);
    db.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)",
        &[],
    )
    .await
    .unwrap();
    db.execute(
        "INSERT INTO users (id, name) VALUES (?, ?)",
        &[SqlValue::Int(1), SqlValue::Text("Alice".into())],
    )
    .await
    .unwrap();

    let app = Arc::new(Kilat::new().with_state(db).get("/users/:id", |c: Ctx| async move {
        let db = c.state::<KilatDB>().unwrap();
        let id = c.param("id").unwrap_or("");
        match bind_model(db, "users", "id", id).await {
            Ok(row) => {
                let name = row.get_str("name").unwrap_or("");
                c.text(StatusCode::OK, name.to_string())
            }
            Err(problem) => kilatrs::IntoResponse::into_response(problem),
        }
    }));

    let ok_res = app.oneshot(Method::GET, "/users/1", HeaderMap::new(), None).await;
    assert_eq!(ok_res.status(), StatusCode::OK);
    assert_eq!(body_string(ok_res).await, "Alice");

    let miss_res = app.oneshot(Method::GET, "/users/999", HeaderMap::new(), None).await;
    assert_eq!(miss_res.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        miss_res.headers().get(http::header::CONTENT_TYPE).unwrap(),
        "application/problem+json"
    );
    let body = body_string(miss_res).await;
    assert!(body.contains("Not Found"));
}

#[tokio::test]
async fn test_kilat_view_syntax_xss_inheritance_helpers_and_errors() {
    let mut templates = HashMap::new();
    templates.insert(
        "layouts/app",
        "<!DOCTYPE html><html><body>@include(\"partials/nav\")<main>@yield(\"content\")</main></body></html>",
    );
    templates.insert("partials/nav", "<nav>{{ app_name ?? \"KilatApp\" }}</nav>");
    templates.insert(
        "home",
        r#"@extends("layouts/app")
@section("content")
{{-- Hidden comment --}}
<h1>Hello {{ user.name ?? "Guest" }}</h1>
<div class="raw">{!! raw_html !!}</div>
@if(user.role == "admin" && !user.banned)
<p>Admin Panel</p>
@elseif(user.age >= 18 || user.vip)
<p>Member</p>
@else
<p>Visitor</p>
@endif
<ul>
@for(item in items)
<li data-idx="{{ loop.index }}" data-first="{{ loop.first }}" data-last="{{ loop.last }}">{{ item }}</li>
@empty
<li>No items</li>
@endfor
</ul>
<form>{{ csrf_field() }}{{ method_field("PUT") }}<a href="{{ route("users.show", {"id": 42}) }}">Link</a><a href="{!! signed_route("users.show", {"id": 42}, 60, "sec") !!}">Signed</a></form>
@endsection"#,
    );

    let view = KilatView::from_map(templates).with_csrf_token("tok123");
    let app = Arc::new(
        Kilat::new()
            .route_named("GET", "/users/:id", "users.show", |c: Ctx| async move {
                c.text(StatusCode::OK, "ok")
            })
            .with_view(view)
            .view_route(
                "/home",
                "home",
                json!({
                    "user": { "name": "<script>alert('xss')</script>", "role": "admin", "banned": false },
                    "raw_html": "<b>bold</b>",
                    "items": ["alpha", "beta"]
                }),
            )
            .get("/guest", |c: Ctx| async move {
                c.render(
                    StatusCode::OK,
                    "home",
                    json!({
                        "user": { "age": 12, "vip": false },
                        "raw_html": "",
                        "items": []
                    }),
                )
            }),
    );

    let res = app.oneshot(Method::GET, "/home", HeaderMap::new(), None).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers().get(http::header::CONTENT_TYPE).unwrap(),
        "text/html; charset=utf-8"
    );
    let html = body_string(res).await;
    assert!(html.contains("<nav>KilatApp</nav>"));
    assert!(!html.contains("Hidden comment"));
    assert!(html.contains("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;"));
    assert!(html.contains("<div class=\"raw\"><b>bold</b></div>"));
    assert!(html.contains("<p>Admin Panel</p>"));
    assert!(html.contains("<li data-idx=\"0\" data-first=\"true\" data-last=\"false\">alpha</li>"));
    assert!(html.contains("<li data-idx=\"1\" data-first=\"false\" data-last=\"true\">beta</li>"));
    assert!(html.contains("<input type=\"hidden\" name=\"_token\" value=\"tok123\">"));
    assert!(html.contains("<input type=\"hidden\" name=\"_method\" value=\"PUT\">"));
    assert!(html.contains("href=\"/users/42\""));
    assert!(html.contains("/users/42?expires="));
    assert!(html.contains("&signature="));

    // Empty @for branch + fallback ?? + @else branch
    let guest_res = app.oneshot(Method::GET, "/guest", HeaderMap::new(), None).await;
    let guest_html = body_string(guest_res).await;
    assert!(guest_html.contains("Hello Guest"));
    assert!(guest_html.contains("<p>Visitor</p>"));
    assert!(guest_html.contains("<li>No items</li>"));

    // Circular @extends detection & syntax errors & path traversal
    let mut bad = HashMap::new();
    bad.insert("a", "@extends(\"b\")");
    bad.insert("b", "@extends(\"a\")");
    bad.insert("unclosed_expr", "hello {{ name");
    bad.insert("unclosed_if", "@if(true) hi");
    bad.insert("unclosed_for", "@for(x in items) {{ x }}");
    let bad_view = KilatView::from_map(bad);

    let circ = bad_view.render("a", &json!({})).unwrap_err();
    assert!(circ.contains("circular @extends"));
    assert!(bad_view.render("unclosed_expr", &json!({})).is_err());
    assert!(bad_view.render("unclosed_if", &json!({})).is_err());
    assert!(bad_view.render("unclosed_for", &json!({})).is_err());
    assert!(bad_view.render("../etc/passwd", &json!({})).is_err());
    assert!(bad_view.render("/etc/passwd", &json!({})).is_err());
}

#[test]
fn test_kilat_view_disk_reload_mtime() {
    let dir = std::env::temp_dir().join(format!(
        "kilat_view_reload_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let tpl_path = dir.join("greet.html");
    std::fs::write(&tpl_path, "v1:{{ name }}").unwrap();

    let view = KilatView::new(&dir).reload(true);
    let out1 = view.render("greet", &json!({"name": "World"})).unwrap();
    assert_eq!(out1, "v1:World");

    // Sleep briefly so filesystem mtime advances on macOS APFS/HFS+
    std::thread::sleep(Duration::from_millis(50));
    std::fs::write(&tpl_path, "v2:{{ name }}").unwrap();

    let out2 = view.render("greet", &json!({"name": "World"})).unwrap();
    assert_eq!(out2, "v2:World");

    let _ = std::fs::remove_dir_all(&dir);
}
