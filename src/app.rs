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
use std::sync::{Arc, RwLock};
use tokio::net::TcpListener;

use crate::context::Ctx;
use crate::laravel_routing::{
    expand_optional_paths, match_domain, ParamConstraint, ResourceController, RouteBuilder,
    RouteDispatcher, RouteInfo, RouteRegistry, SharedRouteRegistry,
};
use crate::middleware::{Middleware, Next};
use crate::response::{IntoResponse, Json, KilatResponse};
use crate::router::{normalize_path, BoxFuture, CompiledRoute, HandlerFn, TrieNode};
use crate::view::{KilatView, ViewEngine};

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

    domain_routes: Vec<CompiledRoute>,
    all_routes: Vec<CompiledRoute>,
    route_registry: SharedRouteRegistry,
    last_route_indices: Vec<usize>,
    last_route_template: Option<String>,
    middlewares: Vec<Middleware>,
    route_middlewares: Vec<Middleware>,
    app_state: Option<Arc<dyn Any + Send + Sync>>,
    view_engine: Option<Arc<dyn ViewEngine>>,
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
            domain_routes: Vec::new(),
            all_routes: Vec::new(),
            route_registry: Arc::new(RwLock::new(RouteRegistry::new())),
            last_route_indices: Vec::new(),
            last_route_template: None,
            middlewares: Vec::new(),
            route_middlewares: Vec::new(),
            app_state: None,
            view_engine: None,
            fallback: None,
            method_not_allowed: None,
            max_body_size: 4 * 1024 * 1024,
        }
    }

    /// Attach a `KilatView` templating engine, automatically wiring this router's named routes.
    pub fn with_view(mut self, view: KilatView) -> Self {
        let wired = view.with_routes(Arc::clone(&self.route_registry));
        self.view_engine = Some(Arc::new(wired));
        self
    }

    /// Attach any custom `ViewEngine` implementation.
    pub fn view_engine(mut self, engine: Arc<dyn ViewEngine>) -> Self {
        self.view_engine = Some(engine);
        self
    }

    /// Return a handle to the shared named-route registry.
    pub fn route_registry(&self) -> SharedRouteRegistry {
        Arc::clone(&self.route_registry)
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
        let expanded = expand_optional_paths(&normalized);
        self.last_route_indices.clear();
        self.last_route_template = Some(normalized);
        for (method, handler) in method_router.handlers {
            for exp_path in &expanded {
                let idx = self.insert_compiled(CompiledRoute {
                    method: method.to_string(),
                    path: exp_path.clone(),
                    handler: handler.clone(),
                    name: None,
                    domain: None,
                    constraints: Vec::new(),
                });
                self.last_route_indices.push(idx);
            }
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

    fn insert_compiled(&mut self, compiled: CompiledRoute) -> usize {
        let method = compiled.method.clone();
        let normalized = compiled.path.clone();
        let idx = self.all_routes.len();
        self.all_routes.push(compiled.clone());

        if compiled.domain.is_some() {
            self.domain_routes.push(compiled);
            return idx;
        }

        if !normalized.contains(':') && !normalized.contains('*') && compiled.constraints.is_empty()
        {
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
        idx
    }

    fn rebuild_method_trie(&mut self, method: &str) {
        let new_trie = {
            let mut t = TrieNode::default();
            for r in &self.all_routes {
                if r.domain.is_none()
                    && r.method == method
                    && (r.path.contains(':') || r.path.contains('*') || !r.constraints.is_empty())
                {
                    t.insert(&r.path, r.clone());
                }
            }
            t
        };
        match method {
            "GET" => self.dynamic_get = new_trie,
            "POST" => self.dynamic_post = new_trie,
            "PUT" => self.dynamic_put = new_trie,
            "DELETE" => self.dynamic_delete = new_trie,
            "PATCH" => self.dynamic_patch = new_trie,
            "OPTIONS" => self.dynamic_options = new_trie,
            "HEAD" => self.dynamic_head = new_trie,
            _ => self.dynamic_all = new_trie,
        }
    }

    fn register<F, Fut, R>(mut self, method: &str, path: &str, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        let normalized = normalize_path(path);
        let expanded = expand_optional_paths(&normalized);
        let handler_fn: HandlerFn = Arc::new(move |ctx| {
            let fut = handler(ctx);
            Box::pin(async move { fut.await.into_response() })
        });
        self.last_route_indices.clear();
        self.last_route_template = Some(normalized);
        for exp_path in expanded {
            let compiled = CompiledRoute {
                method: method.to_string(),
                path: exp_path,
                handler: handler_fn.clone(),
                name: None,
                domain: None,
                constraints: Vec::new(),
            };
            let idx = self.insert_compiled(compiled);
            self.last_route_indices.push(idx);
        }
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
        if let Ok(other_reg) = other.route_registry.read() {
            if let Ok(mut self_reg) = self.route_registry.write() {
                // Copy named routes by inspecting other.all_routes or rebuilding
                for r in self.all_routes.iter() {
                    if let Some(ref name) = r.name {
                        if let Some(entry) = other_reg.get(name) {
                            self_reg.insert(
                                entry.name.clone(),
                                entry.path_template.clone(),
                                entry.domain.clone(),
                            );
                        }
                    }
                }
            }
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
            if let Some(ref name) = route.name {
                if let Ok(mut reg) = self.route_registry.write() {
                    reg.insert(name.clone(), route.path.clone(), route.domain.clone());
                }
            }
            self.insert_compiled(route);
        }
        self
    }

    // -----------------------------------------------------------------------
    // Laravel-Style Web Routing Helpers
    // -----------------------------------------------------------------------

    /// Register a named route directly.
    pub fn route_named<F, Fut, R>(
        self,
        method: &str,
        path: &str,
        name: &str,
        handler: F,
    ) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        self.register(&method.to_uppercase(), path, handler).name(name)
    }

    /// Start a fluent `KilatRouteBuilder` for a route (`app.route_builder("GET", "/users/:id", h).name(...).done()`).
    pub fn route_builder<F, Fut, R>(
        self,
        method: &str,
        path: &str,
        handler: F,
    ) -> KilatRouteBuilder
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        KilatRouteBuilder {
            app: self,
            builder: RouteBuilder::new(method, path, handler),
        }
    }

    /// Add a pre-configured `RouteBuilder` to this router.
    pub fn add_route(mut self, builder: RouteBuilder) -> Self {
        let expanded = expand_optional_paths(&builder.raw_path);
        self.last_route_indices.clear();
        self.last_route_template = Some(builder.raw_path.clone());
        if let Some(ref name) = builder.name {
            if let Ok(mut reg) = self.route_registry.write() {
                reg.insert(name.clone(), builder.raw_path.clone(), builder.domain.clone());
            }
        }
        for exp_path in expanded {
            let idx = self.insert_compiled(CompiledRoute {
                method: builder.method.clone(),
                path: exp_path,
                handler: builder.handler.clone(),
                name: builder.name.clone(),
                domain: builder.domain.clone(),
                constraints: builder.constraints.clone(),
            });
            self.last_route_indices.push(idx);
        }
        self
    }

    /// Assign a route name to the most recently registered route.
    pub fn name(mut self, name: &str) -> Self {
        let mut domain = None;
        for &idx in &self.last_route_indices {
            if let Some(r) = self.all_routes.get_mut(idx) {
                r.name = Some(name.to_string());
                domain = r.domain.clone();
            }
        }
        if let Some(ref tpl) = self.last_route_template {
            if let Ok(mut reg) = self.route_registry.write() {
                reg.insert(name.to_string(), tpl.clone(), domain);
            }
        }
        self
    }

    fn apply_constraint(mut self, param: &str, constraint: ParamConstraint) -> Self {
        let mut methods_to_rebuild = Vec::new();
        for &idx in &self.last_route_indices {
            if let Some(r) = self.all_routes.get_mut(idx) {
                r.constraints.push((param.to_string(), constraint.clone()));
                if r.domain.is_some() {
                    for dr in &mut self.domain_routes {
                        if dr.method == r.method && dr.path == r.path && dr.domain == r.domain {
                            dr.constraints.push((param.to_string(), constraint.clone()));
                        }
                    }
                } else if !methods_to_rebuild.contains(&r.method) {
                    methods_to_rebuild.push(r.method.clone());
                }
            }
        }
        for m in methods_to_rebuild {
            self.has_dynamic = true;
            self.rebuild_method_trie(&m);
        }
        self
    }

    /// Constrain `param` on the last registered route to ASCII digits (`[0-9]+`).
    pub fn where_number(self, param: &str) -> Self {
        self.apply_constraint(param, ParamConstraint::Number)
    }

    /// Constrain `param` on the last registered route to ASCII alphabetic chars (`[a-zA-Z]+`).
    pub fn where_alpha(self, param: &str) -> Self {
        self.apply_constraint(param, ParamConstraint::Alpha)
    }

    /// Constrain `param` on the last registered route to UUID format (`8-4-4-4-12`).
    pub fn where_uuid(self, param: &str) -> Self {
        self.apply_constraint(param, ParamConstraint::Uuid)
    }

    /// Constrain `param` on the last registered route to one of `values`.
    pub fn where_in(self, param: &str, values: &[&str]) -> Self {
        self.apply_constraint(
            param,
            ParamConstraint::In(values.iter().map(|s| (*s).to_string()).collect()),
        )
    }

    /// Constrain `param` on the last registered route to match `pattern`.
    pub fn where_regex(self, param: &str, pattern: &str) -> Self {
        self.apply_constraint(param, ParamConstraint::Regex(pattern.to_string()))
    }

    /// Generate a URL path (with sorted query string for extra params) for a named route.
    pub fn url(&self, name: &str, params: &[(&str, &str)]) -> Result<String, String> {
        let reg = self
            .route_registry
            .read()
            .map_err(|_| "route registry lock poisoned".to_string())?;
        reg.url(name, params)
    }

    /// Generate an HMAC-SHA256 signed URL with expiration TTL (seconds) for a named route.
    pub fn signed_url(
        &self,
        name: &str,
        params: &[(&str, &str)],
        ttl_secs: u64,
        secret: &str,
    ) -> Result<String, String> {
        let reg = self
            .route_registry
            .read()
            .map_err(|_| "route registry lock poisoned".to_string())?;
        reg.signed_url(name, params, ttl_secs, secret)
    }

    /// Register all 7 Laravel resource routes (`index`, `create`, `store`, `show`, `edit`, `update`, `destroy`).
    pub fn resource(self, prefix: &str, ctrl: impl ResourceController) -> Self {
        self.register_resource_inner(prefix, Arc::new(ctrl), true)
    }

    /// Register 5 Laravel API resource routes (`index`, `store`, `show`, `update`, `destroy`).
    pub fn api_resource(self, prefix: &str, ctrl: impl ResourceController) -> Self {
        self.register_resource_inner(prefix, Arc::new(ctrl), false)
    }

    fn register_resource_inner<C: ResourceController>(
        mut self,
        prefix: &str,
        ctrl: Arc<C>,
        include_web_forms: bool,
    ) -> Self {
        let clean = normalize_path(prefix);
        let base = clean.trim_end_matches('/');
        let res_name = base.trim_start_matches('/').replace('/', ".");

        let c_idx = Arc::clone(&ctrl);
        self = self
            .get(base, move |ctx| {
                let c = Arc::clone(&c_idx);
                async move { c.index(ctx).await }
            })
            .name(&format!("{res_name}.index"));

        if include_web_forms {
            let c_create = Arc::clone(&ctrl);
            self = self
                .get(&format!("{base}/create"), move |ctx| {
                    let c = Arc::clone(&c_create);
                    async move { c.create(ctx).await }
                })
                .name(&format!("{res_name}.create"));
        }

        let c_store = Arc::clone(&ctrl);
        self = self
            .post(base, move |ctx| {
                let c = Arc::clone(&c_store);
                async move { c.store(ctx).await }
            })
            .name(&format!("{res_name}.store"));

        let item_path = format!("{base}/:id");
        let c_show = Arc::clone(&ctrl);
        self = self
            .get(&item_path, move |ctx| {
                let c = Arc::clone(&c_show);
                async move { c.show(ctx).await }
            })
            .name(&format!("{res_name}.show"));

        if include_web_forms {
            let c_edit = Arc::clone(&ctrl);
            self = self
                .get(&format!("{base}/:id/edit"), move |ctx| {
                    let c = Arc::clone(&c_edit);
                    async move { c.edit(ctx).await }
                })
                .name(&format!("{res_name}.edit"));
        }

        let c_put = Arc::clone(&ctrl);
        self = self
            .put(&item_path, move |ctx| {
                let c = Arc::clone(&c_put);
                async move { c.update(ctx).await }
            })
            .name(&format!("{res_name}.update"));

        let c_patch = Arc::clone(&ctrl);
        self = self.patch(&item_path, move |ctx| {
            let c = Arc::clone(&c_patch);
            async move { c.update(ctx).await }
        });

        let c_del = Arc::clone(&ctrl);
        self = self
            .delete(&item_path, move |ctx| {
                let c = Arc::clone(&c_del);
                async move { c.destroy(ctx).await }
            })
            .name(&format!("{res_name}.destroy"));

        self
    }

    /// Mount a sub-router scoped to a `Host` header pattern (e.g. `"{tenant}.example.com"`).
    pub fn domain(mut self, host_pattern: &str, sub: Kilat) -> Self {
        for mut route in sub.all_routes {
            route.domain = Some(host_pattern.to_string());
            if let Some(ref name) = route.name {
                if let Ok(mut reg) = self.route_registry.write() {
                    reg.insert(name.clone(), route.path.clone(), route.domain.clone());
                }
            }
            self.insert_compiled(route);
        }
        self
    }

    /// Register a redirect route from `from` to `to` with the given HTTP `status` (e.g. 301/302).
    pub fn redirect(self, from: &str, to: &str, status: StatusCode) -> Self {
        let target = to.to_string();
        self.get(from, move |c: Ctx| {
            let loc = target.clone();
            async move { c.redirect(status, &loc) }
        })
    }

    /// Register a `GET` route that directly renders `template` with `data`.
    pub fn view_route(self, path: &str, template: &str, data: serde_json::Value) -> Self {
        let tpl = template.to_string();
        self.get(path, move |c: Ctx| {
            let tpl = tpl.clone();
            let data = data.clone();
            async move { c.render(StatusCode::OK, &tpl, &data) }
        })
    }

    /// Inspect all registered routes.
    pub fn routes(&self) -> Vec<RouteInfo> {
        self.all_routes
            .iter()
            .map(|r| RouteInfo {
                method: r.method.clone(),
                path: r.path.clone(),
                name: r.name.clone(),
                domain: r.domain.clone(),
                constraints: r
                    .constraints
                    .iter()
                    .map(|(k, c)| (k.clone(), c.describe()))
                    .collect(),
            })
            .collect()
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
        host: Option<&str>,
        params: &mut Vec<(String, String)>,
        domain_params: &mut Vec<(String, String)>,
    ) -> Option<&'a CompiledRoute> {
        if !self.domain_routes.is_empty() {
            if let Some(h) = host {
                for r in &self.domain_routes {
                    if r.method != method.as_str() && r.method != "ALL" {
                        continue;
                    }
                    if let Some(ref pat) = r.domain {
                        if let Some(d_params) = match_domain(pat, h) {
                            let saved = params.len();
                            if match_single_pattern(&r.path, path, params)
                                && r.matches_constraints(params)
                            {
                                *domain_params = d_params;
                                return Some(r);
                            }
                            params.truncate(saved);
                        }
                    }
                }
            }
        }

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

    fn dispatch_ctx(self: &Arc<Self>, mut ctx: Ctx) -> BoxFuture<'static, KilatResponse> {
        let app = Arc::clone(self);
        Box::pin(async move {
            let host = ctx
                .headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            let mut params = Vec::new();
            let mut domain_params = Vec::new();
            let matched = app
                .match_route(
                    &ctx.method,
                    &ctx.path,
                    host.as_deref(),
                    &mut params,
                    &mut domain_params,
                )
                .map(|r| r.handler.clone());
            let is_matched = matched.is_some();

            let path_exists_other_method = if !is_matched && app.method_not_allowed.is_some() {
                let mut probe = Vec::new();
                let mut d_probe = Vec::new();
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
                .any(|m| {
                    m != &ctx.method
                        && app
                            .match_route(m, &ctx.path, host.as_deref(), &mut probe, &mut d_probe)
                            .is_some()
                })
            } else {
                false
            };

            let app_for_disp = Arc::clone(&app);
            let mut extensions = std::mem::take(&mut ctx.extensions);
            extensions.insert(RouteDispatcher(Arc::new(move |re_ctx: Ctx| {
                app_for_disp.dispatch_ctx(re_ctx)
            })));

            let was_overridden = ctx.get("_method_overridden").is_some();
            let body_bytes = ctx.body_bytes().await.ok();
            let method = ctx.method;
            let path = ctx.path;
            let raw_query = ctx.raw_query;
            let headers = ctx.headers;
            let mut rebuilt = Ctx::new(method, path, raw_query, headers, params, None)
                .with_domain_params(domain_params)
                .with_app_state(app.app_state.clone(), app.max_body_size)
                .with_view_engine(app.view_engine.clone())
                .with_extensions(extensions)
                .with_preset_body(body_bytes);
            if was_overridden {
                rebuilt.set("_method_overridden", "1");
            }

            let final_handler: HandlerFn = match matched {
                Some(h) => h,
                None if path_exists_other_method => {
                    app.method_not_allowed.as_ref().unwrap().clone()
                }
                None => match &app.fallback {
                    Some(fb) => fb.clone(),
                    None => Arc::new(|_c: Ctx| {
                        Box::pin(async {
                            (
                                StatusCode::NOT_FOUND,
                                Json(serde_json::json!({"error":"Not Found"})),
                            )
                                .into_response()
                        })
                    }),
                },
            };

            if app.middlewares.is_empty() && (!is_matched || app.route_middlewares.is_empty()) {
                final_handler(rebuilt).await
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
                next.run(rebuilt).await
            }
        })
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
        mut extensions: http::Extensions,
    ) -> BoxFuture<'static, KilatResponse> {
        let app = Arc::clone(self);
        Box::pin(async move {
            let host = headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            let mut params = Vec::new();
            let mut domain_params = Vec::new();
            let matched = app
                .match_route(&method, &path, host.as_deref(), &mut params, &mut domain_params)
                .map(|r| r.handler.clone());
            let is_matched = matched.is_some();

            // Check 405 Method Not Allowed if a custom method_not_allowed_fallback is configured
            let path_exists_other_method = if !is_matched && app.method_not_allowed.is_some() {
                let mut probe = Vec::new();
                let mut d_probe = Vec::new();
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
                .any(|m| {
                    m != &method
                        && app
                            .match_route(m, &path, host.as_deref(), &mut probe, &mut d_probe)
                            .is_some()
                })
            } else {
                false
            };

            let app_for_disp = Arc::clone(&app);
            extensions.insert(RouteDispatcher(Arc::new(move |re_ctx: Ctx| {
                app_for_disp.dispatch_ctx(re_ctx)
            })));

            let ctx = Ctx::new(method, path, raw_query, headers, params, body)
                .with_domain_params(domain_params)
                .with_app_state(app.app_state.clone(), app.max_body_size)
                .with_view_engine(app.view_engine.clone())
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
        let host = headers
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let mut params = Vec::new();
        let mut domain_params = Vec::new();
        let matched = self
            .match_route(&method, &path, host.as_deref(), &mut params, &mut domain_params)
            .map(|r| r.handler.clone());
        let is_matched = matched.is_some();
        let path_exists_other_method = if !is_matched && self.method_not_allowed.is_some() {
            let mut probe = Vec::new();
            let mut d_probe = Vec::new();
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
            .any(|m| {
                m != &method
                    && self
                        .match_route(m, &path, host.as_deref(), &mut probe, &mut d_probe)
                        .is_some()
            })
        } else {
            false
        };

        let app_for_disp = Arc::clone(self);
        let mut extensions = http::Extensions::new();
        extensions.insert(RouteDispatcher(Arc::new(move |re_ctx: Ctx| {
            app_for_disp.dispatch_ctx(re_ctx)
        })));

        let ctx = Ctx::new(method, path, raw_query, headers, params, None)
            .with_domain_params(domain_params)
            .with_app_state(self.app_state.clone(), self.max_body_size)
            .with_view_engine(self.view_engine.clone())
            .with_extensions(extensions)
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

fn match_single_pattern(pattern: &str, path: &str, params: &mut Vec<(String, String)>) -> bool {
    let p_trim = pattern.trim_start_matches('/');
    let s_trim = path.trim_start_matches('/');
    let p_segs: Vec<&str> = if p_trim.is_empty() { vec![] } else { p_trim.split('/').collect() };
    let s_segs: Vec<&str> = if s_trim.is_empty() { vec![] } else { s_trim.split('/').collect() };

    let mut pi = 0;
    let mut si = 0;
    while pi < p_segs.len() {
        let p = p_segs[pi];
        if let Some(wc) = p.strip_prefix('*') {
            let name = if wc.is_empty() { "*" } else { wc };
            params.push((name.to_string(), s_segs[si..].join("/")));
            return true;
        }
        if si >= s_segs.len() {
            return false;
        }
        if let Some(pname) = p.strip_prefix(':') {
            params.push((pname.to_string(), s_segs[si].to_string()));
        } else if p != s_segs[si] {
            return false;
        }
        pi += 1;
        si += 1;
    }
    si == s_segs.len()
}

/// Fluent route builder attached to a `Kilat` instance (`app.route_builder(...)`).
pub struct KilatRouteBuilder {
    app: Kilat,
    builder: RouteBuilder,
}

impl KilatRouteBuilder {
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.builder = self.builder.name(name);
        self
    }

    pub fn domain(mut self, host_pattern: impl Into<String>) -> Self {
        self.builder = self.builder.domain(host_pattern);
        self
    }

    pub fn where_number(mut self, param: impl Into<String>) -> Self {
        self.builder = self.builder.where_number(param);
        self
    }

    pub fn where_alpha(mut self, param: impl Into<String>) -> Self {
        self.builder = self.builder.where_alpha(param);
        self
    }

    pub fn where_uuid(mut self, param: impl Into<String>) -> Self {
        self.builder = self.builder.where_uuid(param);
        self
    }

    pub fn where_in(mut self, param: impl Into<String>, values: &[&str]) -> Self {
        self.builder = self.builder.where_in(param, values);
        self
    }

    pub fn where_regex(mut self, param: impl Into<String>, pattern: impl Into<String>) -> Self {
        self.builder = self.builder.where_regex(param, pattern);
        self
    }

    /// Register the configured route on `Kilat` and return the router.
    pub fn done(self) -> Kilat {
        self.app.add_route(self.builder)
    }

    /// Alias for `.done()`.
    pub fn build(self) -> Kilat {
        self.done()
    }
}
