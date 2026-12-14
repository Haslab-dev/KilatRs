use bytes::Bytes;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as ServerBuilder;
use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;

use crate::context::{Ctx, KilatResponse};
use crate::middleware::{Middleware, Next};
use crate::router::{normalize_path, BoxFuture, CompiledRoute, HandlerFn, TrieNode};

/// Core KilatRS web framework instance.
pub struct Kilat {
    static_get: HashMap<String, CompiledRoute>,
    static_post: HashMap<String, CompiledRoute>,
    static_put: HashMap<String, CompiledRoute>,
    static_delete: HashMap<String, CompiledRoute>,
    static_patch: HashMap<String, CompiledRoute>,
    static_all: HashMap<String, CompiledRoute>,

    dynamic_get: TrieNode,
    dynamic_post: TrieNode,
    dynamic_put: TrieNode,
    dynamic_delete: TrieNode,
    dynamic_patch: TrieNode,
    dynamic_all: TrieNode,
    has_dynamic: bool,

    middlewares: Vec<Middleware>,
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
            static_all: HashMap::new(),
            dynamic_get: TrieNode::default(),
            dynamic_post: TrieNode::default(),
            dynamic_put: TrieNode::default(),
            dynamic_delete: TrieNode::default(),
            dynamic_patch: TrieNode::default(),
            dynamic_all: TrieNode::default(),
            has_dynamic: false,
            middlewares: Vec::new(),
        }
    }

    pub fn use_middleware(mut self, mw: Middleware) -> Self {
        self.middlewares.push(mw);
        self
    }

    fn register<F, Fut>(mut self, method: &str, path: &str, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = KilatResponse> + Send + 'static,
    {
        let normalized = normalize_path(path);
        let handler_fn: HandlerFn = Arc::new(move |ctx| Box::pin(handler(ctx)));
        let compiled = CompiledRoute {
            method: method.to_string(),
            path: normalized.clone(),
            handler: handler_fn,
        };

        if !normalized.contains(':') {
            match method {
                "GET" => { self.static_get.insert(normalized, compiled); }
                "POST" => { self.static_post.insert(normalized, compiled); }
                "PUT" => { self.static_put.insert(normalized, compiled); }
                "DELETE" => { self.static_delete.insert(normalized, compiled); }
                "PATCH" => { self.static_patch.insert(normalized, compiled); }
                _ => { self.static_all.insert(normalized, compiled); }
            }
        } else {
            self.has_dynamic = true;
            match method {
                "GET" => self.dynamic_get.insert(&normalized, compiled),
                "POST" => self.dynamic_post.insert(&normalized, compiled),
                "PUT" => self.dynamic_put.insert(&normalized, compiled),
                "DELETE" => self.dynamic_delete.insert(&normalized, compiled),
                "PATCH" => self.dynamic_patch.insert(&normalized, compiled),
                _ => self.dynamic_all.insert(&normalized, compiled),
            }
        }
        self
    }

    pub fn get<F, Fut>(self, path: &str, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = KilatResponse> + Send + 'static,
    {
        self.register("GET", path, handler)
    }

    pub fn post<F, Fut>(self, path: &str, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = KilatResponse> + Send + 'static,
    {
        self.register("POST", path, handler)
    }

    pub fn put<F, Fut>(self, path: &str, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = KilatResponse> + Send + 'static,
    {
        self.register("PUT", path, handler)
    }

    pub fn delete<F, Fut>(self, path: &str, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = KilatResponse> + Send + 'static,
    {
        self.register("DELETE", path, handler)
    }

    pub fn patch<F, Fut>(self, path: &str, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = KilatResponse> + Send + 'static,
    {
        self.register("PATCH", path, handler)
    }

    pub fn all<F, Fut>(self, path: &str, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = KilatResponse> + Send + 'static,
    {
        self.register("ALL", path, handler)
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
        let app = Arc::clone(self);
        Box::pin(async move {
            let mut params = Vec::new();
            let handler_opt = app.match_route(&method, &path, &mut params).map(|r| r.handler.clone());
            let ctx = Ctx::new(method, path, raw_query, headers, params, body);

            let final_handler: HandlerFn = match handler_opt {
                Some(h) => h,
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
            };

            if app.middlewares.is_empty() {
                final_handler(ctx).await
            } else {
                let next = Next {
                    middlewares: app.middlewares.clone(),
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
            .handle_parts(parts.method, path, raw_query, parts.headers, Some(body))
            .await;
        Ok(res)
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
        let socket_addr: SocketAddr = addr.parse()?;
        let listener = TcpListener::bind(socket_addr).await?;
        let app = Arc::new(self);

        loop {
            let (stream, _) = listener.accept().await?;
            let io = TokioIo::new(stream);
            let app_clone = Arc::clone(&app);

            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let app_inner = Arc::clone(&app_clone);
                    async move { app_inner.handle_request(req).await }
                });
                let _ = ServerBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    }
}
