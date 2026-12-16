use bytes::Bytes;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ServerBuilder;
use std::any::Any;
use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Component, PathBuf};
use std::sync::Arc;
use tokio::net::TcpListener;

use crate::context::Ctx;
use crate::middleware::{Middleware, Next};
use crate::response::{IntoResponse, Json, KilatResponse};
use crate::router::{normalize_path, BoxFuture, CompiledRoute, HandlerFn, TrieNode};

/// Core KilatRS web framework instance with Axum-parity composition.
pub struct Kilat {
    static_get: HashMap<String, CompiledRoute>,
    static_post: HashMap<String, CompiledRoute>,
    static_put: HashMap<String, CompiledRoute>,
    static_delete: HashMap<String, CompiledRoute>,
    static_patch: HashMap<String, CompiledRoute>,
    static_options: HashMap<String, CompiledRoute>,
    static_head: HashMap<String, CompiledRoute>,
    static_all: HashMap<String, CompiledRoute>,

    dynamic_get: TrieNode,
    dynamic_post: TrieNode,
    dynamic_put: TrieNode,
    dynamic_delete: TrieNode,
    dynamic_patch: TrieNode,
    dynamic_options: TrieNode,
    dynamic_head: TrieNode,
    dynamic_all: TrieNode,
    has_dynamic: bool,

    all_routes: Vec<CompiledRoute>,
    middlewares: Vec<Middleware>,
    route_middlewares: Vec<Middleware>,
    app_state: Option<Arc<dyn Any + Send + Sync>>,
    fallback: Option<HandlerFn>,
    method_not_allowed: Option<HandlerFn>,
    max_body_size: usize,
}

impl Default for Kilat {
    fn default() -> Self {
        Self::new()
    }
}

impl Kilat {
    pub fn new() -> Self {
        Self {
            static_get: HashMap::new(),
            static_post: HashMap::new(),
            static_put: HashMap::new(),
            static_delete: HashMap::new(),
            static_patch: HashMap::new(),
            static_options: HashMap::new(),
            static_head: HashMap::new(),
            static_all: HashMap::new(),
            dynamic_get: TrieNode::default(),
            dynamic_post: TrieNode::default(),
            dynamic_put: TrieNode::default(),
            dynamic_delete: TrieNode::default(),
            dynamic_patch: TrieNode::default(),
            dynamic_options: TrieNode::default(),
            dynamic_head: TrieNode::default(),
            dynamic_all: TrieNode::default(),
            has_dynamic: false,
            all_routes: Vec::new(),
            middlewares: Vec::new(),
            route_middlewares: Vec::new(),
            app_state: None,
            fallback: None,
            method_not_allowed: None,
            max_body_size: 4 * 1024 * 1024,
        }
    }

    /// Attach shared application state accessible via `c.state::<T>()`.
    pub fn with_state<S: Send + Sync + 'static>(mut self, state: S) -> Self {
        self.app_state = Some(Arc::new(state));
        self
    }

    /// Set maximum request body size in bytes (0 = unlimited, default 4MB).
    pub fn max_body_size(mut self, bytes: usize) -> Self {
        self.max_body_size = bytes;
        self
    }

    /// Register a global middleware.
    pub fn use_middleware(mut self, mw: Middleware) -> Self {
        self.middlewares.push(mw);
        self
    }

    /// Axum `.layer()` alias for registering middleware on the router.
    pub fn layer(self, mw: Middleware) -> Self {
        self.use_middleware(mw)
    }

    /// Axum `.route_layer()` parity: middleware applied ONLY to matched routes (not 404 fallbacks).
    pub fn route_layer(mut self, mw: Middleware) -> Self {
        self.route_middlewares.push(mw);
        self
    }

    /// Axum `.route(path, MethodRouter)` parity (e.g. `.route("/items", get(list).post(create))`).
    pub fn route(mut self, path: &str, method_router: crate::routing::MethodRouter) -> Self {
        let normalized = normalize_path(path);
        for (method, handler) in method_router.handlers {
            self.insert_compiled(CompiledRoute {
                method: method.to_string(),
                path: normalized.clone(),
                handler,
            });
        }
        self
    }

    /// Axum 0.8 `.method_not_allowed_fallback()` parity (returns 405 when path exists for another method).
    pub fn method_not_allowed_fallback<F, Fut, R>(mut self, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        self.method_not_allowed = Some(Arc::new(move |ctx| {
            let fut = handler(ctx);
            Box::pin(async move { fut.await.into_response() })
        }));
        self
    }

    /// Register a custom 404 fallback handler (Axum `.fallback()` parity).
    pub fn fallback<F, Fut, R>(mut self, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        self.fallback = Some(Arc::new(move |ctx| {
            let fut = handler(ctx);
            Box::pin(async move { fut.await.into_response() })
        }));
        self
    }

    fn insert_compiled(&mut self, compiled: CompiledRoute) {
        let method = compiled.method.clone();
        let normalized = compiled.path.clone();
        self.all_routes.push(compiled.clone());

        if !normalized.contains(':') && !normalized.contains('*') {
            match method.as_str() {
                "GET" => { self.static_get.insert(normalized, compiled); }
                "POST" => { self.static_post.insert(normalized, compiled); }
                "PUT" => { self.static_put.insert(normalized, compiled); }
                "DELETE" => { self.static_delete.insert(normalized, compiled); }
                "PATCH" => { self.static_patch.insert(normalized, compiled); }
                "OPTIONS" => { self.static_options.insert(normalized, compiled); }
                "HEAD" => { self.static_head.insert(normalized, compiled); }
                _ => { self.static_all.insert(normalized, compiled); }
            }
        } else {
            self.has_dynamic = true;
            match method.as_str() {
                "GET" => self.dynamic_get.insert(&normalized, compiled),
                "POST" => self.dynamic_post.insert(&normalized, compiled),
                "PUT" => self.dynamic_put.insert(&normalized, compiled),
                "DELETE" => self.dynamic_delete.insert(&normalized, compiled),
                "PATCH" => self.dynamic_patch.insert(&normalized, compiled),
                "OPTIONS" => self.dynamic_options.insert(&normalized, compiled),
                "HEAD" => self.dynamic_head.insert(&normalized, compiled),
                _ => self.dynamic_all.insert(&normalized, compiled),
            }
        }
    }

    fn register<F, Fut, R>(mut self, method: &str, path: &str, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        let normalized = normalize_path(path);
        let handler_fn: HandlerFn = Arc::new(move |ctx| {
            let fut = handler(ctx);
            Box::pin(async move { fut.await.into_response() })
        });
        let compiled = CompiledRoute {
            method: method.to_string(),
            path: normalized,
            handler: handler_fn,
        };
        self.insert_compiled(compiled);
        self
    }

    pub fn get<F, Fut, R>(self, path: &str, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        self.register("GET", path, handler)
    }

    pub fn post<F, Fut, R>(self, path: &str, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        self.register("POST", path, handler)
    }

    pub fn put<F, Fut, R>(self, path: &str, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        self.register("PUT", path, handler)
    }

    pub fn delete<F, Fut, R>(self, path: &str, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        self.register("DELETE", path, handler)
    }

    pub fn patch<F, Fut, R>(self, path: &str, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        self.register("PATCH", path, handler)
    }

    pub fn options<F, Fut, R>(self, path: &str, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        self.register("OPTIONS", path, handler)
    }

    pub fn head<F, Fut, R>(self, path: &str, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        self.register("HEAD", path, handler)
    }

    pub fn all<F, Fut, R>(self, path: &str, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        self.register("ALL", path, handler)
    }

    /// Merge all routes from another `Kilat` router into this one (Axum `.merge()` parity).
    pub fn merge(mut self, other: Kilat) -> Self {
        for route in other.all_routes {
            self.insert_compiled(route);
        }
        self
    }

    /// Nest another `Kilat` router under `prefix` (Axum `.nest()` parity).
    pub fn nest(mut self, prefix: &str, other: Kilat) -> Self {
        let clean_prefix = normalize_path(prefix);
        let clean_prefix = clean_prefix.trim_end_matches('/');
        for mut route in other.all_routes {
            if route.path == "/" {
                route.path = if clean_prefix.is_empty() {
                    "/".to_string()
                } else {
                    clean_prefix.to_string()
                };
            } else {
                route.path = format!("{clean_prefix}{}", route.path);
            }
            self.insert_compiled(route);
        }
        self
    }

    /// Serve static files from `dir` under `prefix` (e.g., `/public`).
    pub fn static_dir(self, prefix: &str, dir: impl Into<PathBuf>) -> Self {
        self.static_dir_inner(prefix, dir.into(), None)
    }

    /// Serve static files from `dir` under `prefix`, falling back to `fallback_file` (e.g. `"index.html"`)
    /// when a requested asset does not exist — ideal for React/Vue/SPA routes like `/admin/posts/edit`.
    pub fn static_dir_with_spa(
        self,
        prefix: &str,
        dir: impl Into<PathBuf>,
        fallback_file: impl Into<String>,
    ) -> Self {
        self.static_dir_inner(prefix, dir.into(), Some(fallback_file.into()))
    }

    /// Convenience alias for `static_dir_with_spa(prefix, dir, "index.html")`.
    pub fn spa_dir(self, prefix: &str, dir: impl Into<PathBuf>) -> Self {
        self.static_dir_inner(prefix, dir.into(), Some("index.html".to_string()))
    }

    fn static_dir_inner(
        self,
        prefix: &str,
        base_dir: PathBuf,
        spa_fallback: Option<String>,
    ) -> Self {
        let clean_prefix = normalize_path(prefix);
        let trimmed = clean_prefix.trim_end_matches('/').to_string();
        let pattern = format!("{}/{{*filepath}}", trimmed);
        let exact_path = if trimmed.is_empty() { "/".to_string() } else { trimmed };

        let make_handler = |base_dir: PathBuf, spa_fallback: Option<String>| {
            move |c: Ctx| {
                let base = base_dir.clone();
                let fallback = spa_fallback.clone();
                async move {
                    let rel = c.param("filepath").unwrap_or("");
                    let mut rel_path = PathBuf::new();
                    for comp in PathBuf::from(rel).components() {
                        if let Component::Normal(s) = comp {
                            rel_path.push(s);
                        }
                    }
                    let mut full = base.join(&rel_path);
                    if full.is_dir() {
                        if let Some(fb) = &fallback {
                            full = full.join(fb);
                        } else {
                            full = full.join("index.html");
                        }
                    }
                    if let Ok(bytes) = tokio::fs::read(&full).await {
                        let content_type = guess_mime(&full);
                        if let Some(rng) = c.header("range").and_then(|r| r.strip_prefix("bytes=")) {
                            if let Some((s_str, e_str)) = rng.split_once('-') {
                                let total = bytes.len();
                                let start: Option<usize> = s_str.parse().ok();
                                let end: Option<usize> = if e_str.is_empty() {
                                    Some(total.saturating_sub(1))
                                } else {
                                    e_str.parse().ok()
                                };
                                if let (Some(s), Some(mut e)) = (start, end) {
                                    if s < total && e >= s {
                                        if e >= total {
                                            e = total - 1;
                                        }
                                        let slice = bytes[s..=e].to_vec();
                                        let mut res = http::Response::new(Full::new(Bytes::from(slice)));
                                        *res.status_mut() = StatusCode::PARTIAL_CONTENT;
                                        res.headers_mut().insert(
                                            http::header::CONTENT_TYPE,
                                            HeaderValue::from_static(content_type),
                                        );
                                        res.headers_mut().insert(
                                            http::header::ACCEPT_RANGES,
                                            HeaderValue::from_static("bytes"),
                                        );
                                        if let Ok(cr) = HeaderValue::from_str(&format!("bytes {s}-{e}/{total}")) {
                                            res.headers_mut().insert(http::header::CONTENT_RANGE, cr);
                                        }
                                        return res;
                                    } else {
                                        let mut res = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
                                        if let Ok(cr) = HeaderValue::from_str(&format!("bytes */{total}")) {
                                            res.headers_mut().insert(http::header::CONTENT_RANGE, cr);
                                        }
                                        return res;
                                    }
                                }
                            }
                        }
                        let mut res = http::Response::new(Full::new(Bytes::from(bytes)));
                        res.headers_mut().insert(
                            http::header::CONTENT_TYPE,
                            HeaderValue::from_static(content_type),
                        );
                        res.headers_mut().insert(
                            http::header::ACCEPT_RANGES,
                            HeaderValue::from_static("bytes"),
                        );
                        return res;
                    }
                    if let Some(fb) = fallback {
                        let fb_path = base.join(fb);
                        if let Ok(bytes) = tokio::fs::read(&fb_path).await {
                            let content_type = guess_mime(&fb_path);
                            let mut res = http::Response::new(Full::new(Bytes::from(bytes)));
                            res.headers_mut().insert(
                                http::header::CONTENT_TYPE,
                                HeaderValue::from_static(content_type),
                            );
                            return res;
                        }
                    }
                    (StatusCode::NOT_FOUND, "Not Found").into_response()
                }
            }
        };

        let h1 = make_handler(base_dir.clone(), spa_fallback.clone());
        let h2 = make_handler(base_dir, spa_fallback);
        self.get(&pattern, h1).get(&exact_path, h2)
    }

    /// Register built-in `/openapi.json` and `/docs` Swagger UI endpoints for all routes registered so far.
    pub fn swagger(self, title: impl Into<String>, version: impl Into<String>) -> Self {
        let title_s = title.into();
        let ver_s = version.into();
        let mut paths = serde_json::Map::new();
        for r in &self.all_routes {
            if r.path == "/openapi.json" || r.path == "/docs" {
                continue;
            }
            let mut oa_path = r.path.clone();
            let mut params = Vec::new();
            for seg in r.path.split('/') {
                if let Some(name) = seg.strip_prefix(':') {
                    oa_path = oa_path.replacen(seg, &format!("{{{name}}}"), 1);
                    params.push(serde_json::json!({
                        "name": name,
                        "in": "path",
                        "required": true,
                        "schema": { "type": "string" }
                    }));
                }
            }
            let entry = paths
                .entry(oa_path)
                .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
            if let Some(obj) = entry.as_object_mut() {
                let mut op = serde_json::json!({ "responses": { "200": { "description": "OK" } } });
                if !params.is_empty() {
                    op["parameters"] = serde_json::Value::Array(params);
                }
                obj.insert(r.method.to_lowercase(), op);
            }
        }
        let spec = Arc::new(serde_json::json!({
            "openapi": "3.0.3",
            "info": { "title": title_s, "version": ver_s },
            "paths": paths
        }));
        let html = Arc::new(format!(
            "<!DOCTYPE html><html><head><title>{title_s} - API Docs</title><link rel=\"stylesheet\" href=\"https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css\"></head><body><div id=\"swagger-ui\"></div><script src=\"https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js\"></script><script>SwaggerUIBundle({{url:'/openapi.json',dom_id:'#swagger-ui'}});</script></body></html>"
        ));

        self.get("/openapi.json", move |_c: Ctx| {
            let spec = Arc::clone(&spec);
            async move { Json((*spec).clone()) }
        })
        .get("/docs", move |_c: Ctx| {
            let html = Arc::clone(&html);
            async move { crate::response::Html((*html).clone()) }
        })
    }

    fn match_route<'a>(
        &'a self,
        method: &Method,
        path: &str,
        params: &mut Vec<(String, String)>,
    ) -> Option<&'a CompiledRoute> {
        let static_hit = match *method {
            Method::GET => self.static_get.get(path),
            Method::POST => self.static_post.get(path),
            Method::PUT => self.static_put.get(path),
            Method::DELETE => self.static_delete.get(path),
            Method::PATCH => self.static_patch.get(path),
            Method::OPTIONS => self.static_options.get(path),
            Method::HEAD => self.static_head.get(path),
            _ => None,
        };
        if static_hit.is_some() {
            return static_hit;
        }
        if !self.static_all.is_empty() {
            if let Some(hit) = self.static_all.get(path) {
                return Some(hit);
            }
        }

        if self.has_dynamic {
            let trie = match *method {
                Method::GET => Some(&self.dynamic_get),
                Method::POST => Some(&self.dynamic_post),
                Method::PUT => Some(&self.dynamic_put),
                Method::DELETE => Some(&self.dynamic_delete),
                Method::PATCH => Some(&self.dynamic_patch),
                Method::OPTIONS => Some(&self.dynamic_options),
                Method::HEAD => Some(&self.dynamic_head),
                _ => None,
            };
            if let Some(t) = trie {
                if let Some(hit) = t.match_path(path, params) {
                    return Some(hit);
                }
            }
            if let Some(hit) = self.dynamic_all.match_path(path, params) {
                return Some(hit);
            }
        }

        None
    }

    /// Handle a single incoming request (also usable directly in unit tests).
    pub fn handle_parts(
        self: &Arc<Self>,
        method: Method,
        path: String,
        raw_query: String,
        headers: http::HeaderMap,
        body: Option<Incoming>,
    ) -> BoxFuture<'static, KilatResponse> {
        self.handle_parts_with_extensions(
            method,
            path,
            raw_query,
            headers,
            body,
            http::Extensions::new(),
        )
    }

    fn handle_parts_with_extensions(
        self: &Arc<Self>,
        method: Method,
        path: String,
        raw_query: String,
        headers: http::HeaderMap,
        body: Option<Incoming>,
        extensions: http::Extensions,
    ) -> BoxFuture<'static, KilatResponse> {
        let app = Arc::clone(self);
        Box::pin(async move {
            let mut params = Vec::new();
            let matched = app.match_route(&method, &path, &mut params).map(|r| r.handler.clone());
            let is_matched = matched.is_some();

            // Check 405 Method Not Allowed if a custom method_not_allowed_fallback is configured
            let path_exists_other_method = if !is_matched && app.method_not_allowed.is_some() {
                let mut probe = Vec::new();
                [
                    Method::GET,
                    Method::POST,
                    Method::PUT,
                    Method::DELETE,
                    Method::PATCH,
                    Method::OPTIONS,
                    Method::HEAD,
                ]
                .iter()
                .any(|m| m != &method && app.match_route(m, &path, &mut probe).is_some())
            } else {
                false
            };

            let ctx = Ctx::new(method, path, raw_query, headers, params, body)
                .with_app_state(app.app_state.clone(), app.max_body_size)
                .with_extensions(extensions);

            let final_handler: HandlerFn = match matched {
                Some(h) => h,
                None if path_exists_other_method => app.method_not_allowed.as_ref().unwrap().clone(),
                None => match &app.fallback {
                    Some(fb) => fb.clone(),
                    None => Arc::new(|_c: Ctx| {
                        Box::pin(async {
                            let mut res = http::Response::new(Full::new(Bytes::from_static(
                                br#"{"error":"Not Found"}"#,
                            )));
                            *res.status_mut() = StatusCode::NOT_FOUND;
                            res.headers_mut().insert(
                                http::header::CONTENT_TYPE,
                                HeaderValue::from_static("application/json"),
                            );
                            res
                        })
                    }),
                },
            };

            if app.middlewares.is_empty() && (!is_matched || app.route_middlewares.is_empty()) {
                final_handler(ctx).await
            } else {
                let mut chain = app.middlewares.clone();
                if is_matched && !app.route_middlewares.is_empty() {
                    chain.extend(app.route_middlewares.iter().cloned());
                }
                let next = Next {
                    middlewares: chain,
                    index: 0,
                    final_handler,
                };
                next.run(ctx).await
            }
        })
    }

    pub async fn handle_request(
        self: &Arc<Self>,
        req: Request<Incoming>,
    ) -> Result<KilatResponse, Infallible> {
        let (parts, body) = req.into_parts();
        let path = parts.uri.path().to_string();
        let raw_query = parts.uri.query().unwrap_or("").to_string();
        let res = self
            .handle_parts_with_extensions(
                parts.method,
                path,
                raw_query,
                parts.headers,
                Some(body),
                parts.extensions,
            )
            .await;
        Ok(res)
    }

    /// Execute an in-memory request with optional body bytes (Tower `ServiceExt::oneshot` parity).
    pub async fn oneshot(
        self: &Arc<Self>,
        method: Method,
        uri: &str,
        headers: http::HeaderMap,
        body: Option<Bytes>,
    ) -> KilatResponse {
        let (path, raw_query) = match uri.split_once('?') {
            Some((p, q)) => (p.to_string(), q.to_string()),
            None => (uri.to_string(), String::new()),
        };
        let mut params = Vec::new();
        let matched = self.match_route(&method, &path, &mut params).map(|r| r.handler.clone());
        let is_matched = matched.is_some();
        let path_exists_other_method = if !is_matched && self.method_not_allowed.is_some() {
            let mut probe = Vec::new();
            [
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::DELETE,
                Method::PATCH,
                Method::OPTIONS,
                Method::HEAD,
            ]
            .iter()
            .any(|m| m != &method && self.match_route(m, &path, &mut probe).is_some())
        } else {
            false
        };

        let ctx = Ctx::new(method, path, raw_query, headers, params, None)
            .with_app_state(self.app_state.clone(), self.max_body_size)
            .with_preset_body(body);

        let final_handler: HandlerFn = match matched {
            Some(h) => h,
            None if path_exists_other_method => self.method_not_allowed.as_ref().unwrap().clone(),
            None => match &self.fallback {
                Some(fb) => fb.clone(),
                None => Arc::new(|_c: Ctx| {
                    Box::pin(async {
                        (StatusCode::NOT_FOUND, Json(serde_json::json!({"error":"Not Found"})))
                            .into_response()
                    })
                }),
            },
        };

        if self.middlewares.is_empty() && (!is_matched || self.route_middlewares.is_empty()) {
            final_handler(ctx).await
        } else {
            let mut chain = self.middlewares.clone();
            if is_matched && !self.route_middlewares.is_empty() {
                chain.extend(self.route_middlewares.iter().cloned());
            }
            let next = Next {
                middlewares: chain,
                index: 0,
                final_handler,
            };
            next.run(ctx).await
        }
    }

    /// Start the HTTP server on the given address (e.g., "0.0.0.0:3000").
    pub async fn listen(self, addr: &str) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        println!("⚡ KilatRS listening on http://{}", addr);
        self.listen_quiet(addr).await
    }

    /// Start the HTTP server without startup banner logging (ideal for benchmarks).
    pub async fn listen_quiet(
        self,
        addr: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.listen_with_graceful_shutdown(addr, std::future::pending::<()>())
            .await
    }

    /// Start the HTTP server with graceful shutdown on `signal` (Axum `with_graceful_shutdown` parity).
    pub async fn listen_with_graceful_shutdown<F>(
        self,
        addr: &str,
        signal: F,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let socket_addr: SocketAddr = addr.parse()?;
        let listener = TcpListener::bind(socket_addr).await?;
        let app = Arc::new(self);
        tokio::pin!(signal);

        loop {
            tokio::select! {
                _ = &mut signal => {
                    break;
                }
                accepted = listener.accept() => {
                    let (stream, _) = accepted?;
                    let _ = stream.set_nodelay(true);
                    let io = TokioIo::new(stream);
                    let app_clone = Arc::clone(&app);

                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let app_inner = Arc::clone(&app_clone);
                            async move { app_inner.handle_request(req).await }
                        });
                        let _ = ServerBuilder::new(TokioExecutor::new())
                            .serve_connection_with_upgrades(io, svc)
                            .await;
                    });
                }
            }
        }
        Ok(())
    }
}

fn guess_mime(path: &std::path::Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "json" => "application/json",
        "txt" => "text/plain; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}
