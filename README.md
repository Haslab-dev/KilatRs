# ⚡ KilatRS

A lightweight, high-performance Rust web & IoT framework inspired by **KilatJS**, built on **Hyper 1.x + Tokio** with **Axum 0.8 parity**.

📖 **Documentation:** [https://haslab-dev.github.io/KilatRs/](https://haslab-dev.github.io/KilatRs/)

## v0.6.0 Highlights

- **Hyper 1.x + Tokio**: O(1) per-method static route map + per-method segment radix/trie for dynamic `{param}` / `:param` and wildcard routes, plus zero-alloc query lookup.
- **Axum 0.8 Parity**: Typed extractors (`Json`, `Query`, `Path`, `State`, `Form`, `Extension`), `Router` / `MethodRouter` composition (`.route()`, `.nest()`, `.merge()`, `.layer()`, `.route_layer()`), `spa_dir()` static SPA serving, and in-memory `app.oneshot()` testing.
- **RFC 7807 `ProblemDetail`**: Standardized machine-readable HTTP error responses.
- **OpenAPI `/docs` & Prometheus `/metrics`**: Built-in `.swagger("Title", "0.6.0")` Swagger UI / OpenAPI spec and `metrics()` Prometheus exposition.
- **Resilience & Observability**: `trace_context()` (W3C `traceparent`), `structured_logger()`, `idempotency()`, `concurrency_limiter()`, `CircuitBreaker`, `deprecation()`, `rate_limit()`, `timeout()`, `etag()`, `cors()`, and `healthcheck()`.
- **Byte-Range `206 Partial Content`**: Resumable firmware and asset streaming via `ota_router()` / `206 Partial Content`.
- **IoT Protocol Suite (`kilatrs::iot`)**:
  - Embedded MQTT v3.1.1 broker (`MqttBroker`: `handle`, `publish`, `subscribe_channel`, `listen`)
  - CoAP over UDP (`CoapRouter`)
  - Pure-Rust RFC 8949 CBOR (`cbor::encode` / `cbor::decode`)
  - Device Shadows (`ShadowStore`) & OTA manifests (`ota_manifest`, `ota_router`)

## v0.4.0 Production, AI & Edge Security

- **Key-Value Store (`kilatrs::store`)**: `Store` trait + in-memory `MemoryStore` with TTL expiration.
- **Background Jobs & Cron (`kilatrs::jobs`)**: `JobQueue` (concurrency, exponential backoff, DLQ) and `CronScheduler` (interval & 5-field cron).
- **Webhooks (`kilatrs::webhook`)**: Pure-Rust HMAC-SHA256 `sign_webhook`, `verify_webhook`, and `webhook_verifier()` middleware.
- **MCP Server (`kilatrs::mcp`)**: JSON-RPC 2.0 Model Context Protocol `McpServer` for tools, resources, and prompts.
- **MQTT-WS & mTLS (`kilatrs::iot`)**: `MqttBroker::ws_router()` for MQTT over WebSockets and `MtlsAuth` for client certificate CN enforcement.
- **CBOR-RPC (`kilatrs::iot::rpc`)**: Lightweight `CborRpcServer` / `CborRpcClient` over HTTP.

## v0.5.0 Full-Stack Suite (KilatDB, OAuth2/RBAC, Storage, Rooms)

- **KilatDB (`kilatrs::db`)**: Pure-Rust multi-dialect `QueryBuilder` (Postgres/MySQL/SQLite), `Migrator` with `_kilat_migrations` tracking, `KilatDB::tx` transactions, `InMemorySqlBackend`, and `SqlStore` (`Store` trait adapter).
- **OAuth2, JWT & RBAC (`kilatrs::auth`)**: `OAuth2Config` with `generate_pkce()`, `JwksCache`, HS256 `jwt_auth()`, `require_role()` / `require_permission()` RBAC middlewares, and `RefreshTokenManager` rotation.
- **Object Storage (`kilatrs::storage`)**: Unified `ObjectStorage` trait with `LocalStorage` (path-traversal safe) and `S3Storage` (AWS SigV4 signing & presigned URLs).
- **Real-Time Rooms (`kilatrs::rooms`)**: `RoomHub` for topic/channel pub-sub, broadcast/direct messaging, and client presence tracking.

## v0.6.0 Laravel-Style Routing & KilatView

- **Named Routes & Signed URLs**: `.name("users.show")` + `app.url("users.show", &[("id", "42")])` and HMAC-SHA256 `app.signed_url("verify", &[("id", "1")], 300, secret)` enforced by `signed_middleware(secret)`.
- **Constraints & Optional Params**: `.where_number("id")`, `.where_uuid("uuid")`, `.where_alpha()`, `.where_in()`, `.where_regex()`, and optional `{param?}` segments (e.g. `"/users/{id?}"`).
- **Resource Controllers & Subdomains**: `.resource("/posts", PostsCtrl)` (7 CRUD routes) / `.api_resource("/posts", PostsCtrl)` (5 API routes), `.domain("{tenant}.example.com", sub)`, `method_override()` (`_method` / `X-HTTP-Method-Override`), and `db::bind_model(&db, "users", "id", &id)`.
- **KilatView (`kilatrs::view`)**: Zero-dependency AST-compiled HTML templates (`KilatView::new("views")` / `KilatView::from_map(...)`) with `{{ expr }}` auto-XSS escaping, `@extends` / `@section` layouts, `@if` / `@foreach`, `@route` / `@csrf` helpers, and `app.with_view(view)` + `c.render(StatusCode::OK, "home", data)`.

## Installation

```toml
[dependencies]
kilatrs = "0.6"
tokio = { version = "1.40", features = ["full"] }
```

## Quick Start

```rust
use kilatrs::{routing, Ctx, Json, Path, Router, cors, metrics, trace_context};
use serde_json::json;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let app = Router::new()
        .route("/", routing::get(|_c: Ctx| async { "Hi from KilatRS!" }))
        .route("/users/{id}", routing::get(|c: Ctx| async move {
            let Path(id) = c.extract::<Path<u64>>()?;
            Ok::<_, kilatrs::ProblemDetail>(Json(json!({ "id": id })))
        }))
        .swagger("KilatRS API", "0.6.0")
        .layer(metrics())
        .layer(trace_context())
        .layer(cors());

    app.listen("127.0.0.1:3000").await
}
```

## IoT Protocol Suite (`kilatrs::iot`)

```rust
use std::sync::Arc;
use kilatrs::iot::{CoapResponse, CoapRouter, MqttBroker};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let broker = Arc::new(MqttBroker::new());
    broker.handle("devices/+/telemetry", |msg| async move {
        println!("MQTT [{}]: {} bytes", msg.topic, msg.payload.len());
    });

    let coap = CoapRouter::new()
        .get("/health", |_req| async { CoapResponse::text("ok") });

    tokio::spawn(async move { broker.listen("0.0.0.0:1883").await.unwrap(); });
    coap.listen("0.0.0.0:5683").await
}
```

## Run Tests

```bash
cargo test
```

## Run Benchmarks (KilatRS vs Axum vs Actix Web)

```bash
cd benchmarks
./run_bench.sh
```
