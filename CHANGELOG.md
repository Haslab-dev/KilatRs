# Changelog — KilatRS

## [0.6.0] - 2026-12-16

### Added
- **Laravel-Style Web Routing (`kilatrs::laravel_routing`, `kilatrs::db::bind_model`)**:
  - Named routes (`.route_named`, `.route_builder`, `.name`), `url()`, `signed_url()` (HMAC-SHA256), and `signed_middleware()` (`403` RFC 7807).
  - Constraints (`where_number`, `where_alpha`, `where_uuid`, `where_in`, `where_regex`), boot-time optional params (`:id?` / `{id?}`), `resource()` (7 routes) / `api_resource()` (5 routes), `domain()`, `method_override()`, `redirect()`, `view_route()`, `routes()`, and `bind_model()`.
- **`KilatView` Templating Engine (`kilatrs::view`)**:
  - Pluggable `ViewEngine` trait + `Ctx::render(status, name, data)`.
  - Zero-dep Lexer/AST/Renderer supporting `{{ expr }}` (auto-XSS + `??`), `{!! expr !!}`, `@if/@elseif/@else/@endif`, `@for/@empty/@endfor` (`loop.index`/`first`/`last`), `@extends/@section/@endsection/@yield/@include`, `{{-- --}}`, `route()`, `signed_route()`, `csrf_field()`, `method_field()`, circular `@extends` detection, path traversal guard, and dev reload.

## [0.5.0] - 2026-12-16

### Added
- **`KilatDB` (`kilatrs::db`)**: Multi-dialect `QueryBuilder` (`Sqlite`, `Postgres`, `MySql`, cursor pagination, soft delete), `DbBackend` trait + `KilatDB` (`tx` auto-rollback, `savepoint`), shared `Migrator` (`_kilat_migrations`), persistent `SqlStore`, and slow-query logger.
- **Auth & Identity (`kilatrs::auth`)**: `OAuth2Config` + `PkceChallenge`, `JwksCache` + HS256/JWKS verification, RBAC (`jwt_auth`, `require_role`, `require_permission`), and `RefreshTokenManager` with reuse detection.
- **Unified Object Storage (`kilatrs::storage`)**: `ObjectStorage` trait (`LocalStorage` + `S3Storage` with pure-Rust AWS SigV4 signing & presigned URLs).
- **WebSocket Rooms (`kilatrs::rooms`)**: `RoomHub` (`join`, `leave`, `broadcast`, `presence`).
- **Security Hardening**: Adversarial malformed-packet fuzz-style stress tests across CBOR, CoAP, MQTT, and WebSocket frame parsers.

## [0.4.0] - 2026-12-16

### Added
- **Unified `Store` Trait (`kilatrs::store`)**: Async `Store` trait (`get`, `set`, `delete`, `incr`) + `MemoryStore` with TTL expiration.
- **Background Jobs, Cron & Webhooks (`kilatrs::jobs`, `kilatrs::webhook`)**: `JobQueue` (worker pool, exponential backoff retry, DLQ, graceful shutdown), `CronScheduler` (`every` + 5-field `schedule`), and pure-Rust HMAC-SHA256 `sign_webhook` / `verify_webhook` (anti-replay) / `webhook_verifier`.
- **Model Context Protocol (`kilatrs::mcp`)**: `McpServer` (`.tool()`, `.resource()`, `.prompt()`, `.router()`) serving JSON-RPC 2.0 `POST` + `GET` SSE.
- **IoT & Edge Security (`kilatrs::iot`)**: RFC 6455 MQTT over WebSockets (`Broker::ws_router()`) + mTLS (`ClientCertInfo`, `AllowedCNs`, `MtlsAuth`, `mtls_auth`).
- **CBOR-RPC (`kilatrs::iot::rpc`)**: `CborRpcServer` & `CborRpcClient` over `POST application/cbor`.

## [0.3.0] - 2026-12-15

### Added
- **IoT Protocol Suite (`kilatrs::iot`)** — zero new crates:
  - **MQTT v3.1.1 Embedded Broker**: Wire codec (`CONNECT`, `CONNACK`, `PUBLISH` QoS 0/1, `PUBACK`, `SUBSCRIBE`, `SUBACK`, `UNSUBSCRIBE`, `PINGREQ`, `DISCONNECT`), `+`/`#` topic wildcards, Retained Messages, Last Will & Testament (LWT), `set_auth`, `handle()` topic router, and `subscribe_channel` broadcast for SSE/HTTP bridging.
  - **CoAP over UDP (RFC 7252)**: `CoapPacket` codec + `CoapRouter` (`get`, `post`, `put`, `delete` with `:param` matching).
  - **CBOR Codec (RFC 8949)**: Pure Rust `cbor::encode` / `cbor::decode` with `serde_json::Value` conversions.
  - **IoT Gateway Helpers**: `ShadowStore` (desired/reported/delta with `$things/{id}/shadow/update/delta` MQTT sync) and `ota_manifest` / `ota_router` with Byte-Range `206` support.

## [0.2.0] - 2026-12-15

### Added
- **Polyglot Observability**: `trace_context()` (W3C `traceparent`/`tracestate`) and `structured_logger()` with automatic PII redaction.
- **Production Resilience**: `idempotency(ttl)` (`Idempotency-Key` replay), `concurrency_limiter(max, retry)` (load shedding -> RFC 7807 `503` + `Retry-After`), and `CircuitBreaker`.
- **Modern HTTP**: RFC 8594 `deprecation(sunset, link)` and RFC 9110 Byte-Range (`206 Partial Content` / `416` / `Accept-Ranges: bytes`) in `static_dir` & `spa_dir`.

## [0.1.2] - 2026-12-15

### Added
- **RFC 7807 Problem Details**: `ProblemDetail` (`IntoResponse` with `application/problem+json`).
- **Full Production Middlewares**: `basic_auth()`, `csrf()`, `cache(ttl)`, `compress(min_bytes)` (gzip via `flate2`), `catch_panic()`, and Prometheus `metrics()` (`/metrics`).
- **Built-in OpenAPI / Swagger**: `Router::swagger(title, version)` serving `/openapi.json` and `/docs`.

## [0.1.1] - 2026-12-15

### Added
- **SPA Static Fallback**: Added `Router::static_dir_with_spa(prefix, dir, fallback_file)` and `Router::spa_dir(prefix, dir)` to serve static assets with automatic `index.html` fallback for client-side SPA routes (e.g. `/admin/posts/edit`), including exact prefix matching (`/admin`).

## [0.1.0] - 2026-12-15

### Added
- **Core Engine**: `hyper 1.13` + `tokio 1.54` with O(1) static route maps and per-method segment radix/trie (`:param`, `[param]`, `{param}`, `*filepath`, `{*filepath}`).
- **Full Rust Axum 0.8 Parity**:
  - `Router` alias, `MethodRouter` (`routing::get().post().put().delete().patch()`), `.route()`, `.nest()`, `.merge()`, `.layer()`, `.route_layer()`, `.fallback()`, `.method_not_allowed_fallback()`, `.oneshot()`.
  - Typed extractors (`FromRequestParts` / `FromRequest`): `Path<T>`, `PathMap`, `Query<T>`, `RawQuery`, `Json<T>`, `Form<T>`, `State<S>`, `Extension<T>`, `HeaderMap`, `Method`, `Bytes`, `String`, `Option<T>`.
  - Response types (`IntoResponse`): `Json`, `Html`, `Form`, `Redirect::{to, temporary, permanent}`, `AppendHeaders`, `NoContent`, `Created<T>`, `Sse`/`SseEvent`, `KilatError`.
- **Production Middlewares**: `cors`, `logger`, `request_id`, `rate_limit`, `timeout`, `bearer_auth`, `secure_headers`, `etag`, `healthcheck`, `set_response_header`, `from_fn`, plus static directory serving and graceful shutdown.
- **Documentation Site**: GitHub Pages landing page, installation guide, API reference, tutorial, and examples.
