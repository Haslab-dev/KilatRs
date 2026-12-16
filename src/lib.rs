pub mod app;
pub mod auth;
pub mod context;
pub mod db;
pub mod extract;
pub mod iot;
pub mod jobs;
pub mod laravel_routing;
pub mod mcp;
pub mod middleware;
pub mod resilience;
pub mod response;
pub mod rooms;
pub mod router;
pub mod routing;
pub mod storage;
pub mod store;
pub mod view;
pub mod webhook;

pub use app::{Kilat, KilatRouteBuilder};
/// Axum-compatible alias for `Kilat`.
pub use app::Kilat as Router;
pub use auth::{
    base64url_decode, base64url_encode, generate_pkce, jwt_auth, require_permission, require_role,
    sign_jwt_hs256, verify_jwt_hs256, verify_jwt_with_jwks, AuthError, AuthIdentity, Jwk, JwkSet,
    JwksCache, JwtClaims, JwtHeader, JwtVerifyOptions, OAuth2Config, PkceChallenge,
    RefreshTokenManager, RefreshTokenPair,
};
pub use context::Ctx;
pub use db::{
    bind_model, DbBackend, DbError, DbFuture, Dialect, InMemorySqlBackend, JoinKind, KilatDB,
    Migration, Migrator, Order, QueryBuilder, SlowQueryHook, SqlRow, SqlStore, SqlValue,
};
pub use extract::{
    Extension, Form, FromRequest, FromRequestParts, Path, PathMap, Query, RawQuery, State,
};
pub use jobs::{matches_cron, CronScheduler, DeadLetterJob, JobQueue};
pub use laravel_routing::{
    method_override, signed_middleware, ParamConstraint, ResourceController, RouteBuilder,
    RouteInfo, RouteRegistry, SharedRouteRegistry,
};
pub use mcp::McpServer;
pub use middleware::{
    basic_auth, bearer_auth, cache, catch_panic, compress, cors, csrf, etag, from_fn,
    healthcheck, logger, metrics, rate_limit, request_id, secure_headers, set_response_header,
    timeout, Middleware, Next,
};
pub use resilience::{
    concurrency_limiter, deprecation, idempotency, structured_logger, trace_context,
    CircuitBreaker,
};
pub use response::{
    AppendHeaders, Created, Html, IntoResponse, Json, KilatError, KilatResponse, NoContent,
    ProblemDetail, Redirect, Sse, SseEvent,
};
pub use rooms::{ClientPresence, RoomHub, RoomMessage, RoomSubscription};
pub use routing::MethodRouter;
pub use storage::{
    LocalStorage, ObjectMeta, ObjectStorage, S3Config, S3Storage, SigV4Headers, StorageError,
    StorageFuture,
};
pub use store::{MemoryStore, Store, StoreError, StoreFuture};
pub use view::{KilatView, ViewEngine};
pub use webhook::{hmac_sha256, sha256, sign_webhook, verify_webhook, webhook_verifier, WebhookError};
