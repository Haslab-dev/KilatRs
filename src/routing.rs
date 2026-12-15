use std::future::Future;
use std::sync::Arc;

use crate::context::Ctx;
use crate::response::IntoResponse;
use crate::router::HandlerFn;

/// Composable per-path HTTP method router (Axum `routing::MethodRouter` parity).
///
/// Example:
/// ```ignore
/// use kilatrs::{Router, routing::{get, post}};
/// let app = Router::new().route("/items", get(list_items).post(create_item));
/// ```
#[derive(Clone, Default)]
pub struct MethodRouter {
    pub(crate) handlers: Vec<(&'static str, HandlerFn)>,
}

impl MethodRouter {
    pub fn new() -> Self {
        Self {
            handlers: Vec::new(),
        }
    }

    fn add<F, Fut, R>(mut self, method: &'static str, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        let h: HandlerFn = Arc::new(move |ctx| {
            let fut = handler(ctx);
            Box::pin(async move { fut.await.into_response() })
        });
        self.handlers.push((method, h));
        self
    }

    pub fn get<F, Fut, R>(self, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        self.add("GET", handler)
    }

    pub fn post<F, Fut, R>(self, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        self.add("POST", handler)
    }

    pub fn put<F, Fut, R>(self, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        self.add("PUT", handler)
    }

    pub fn delete<F, Fut, R>(self, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        self.add("DELETE", handler)
    }

    pub fn patch<F, Fut, R>(self, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        self.add("PATCH", handler)
    }

    pub fn options<F, Fut, R>(self, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        self.add("OPTIONS", handler)
    }

    pub fn head<F, Fut, R>(self, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        self.add("HEAD", handler)
    }

    pub fn any<F, Fut, R>(self, handler: F) -> Self
    where
        F: Fn(Ctx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse + 'static,
    {
        self.add("ALL", handler)
    }
}

pub fn get<F, Fut, R>(handler: F) -> MethodRouter
where
    F: Fn(Ctx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoResponse + 'static,
{
    MethodRouter::new().get(handler)
}

pub fn post<F, Fut, R>(handler: F) -> MethodRouter
where
    F: Fn(Ctx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoResponse + 'static,
{
    MethodRouter::new().post(handler)
}

pub fn put<F, Fut, R>(handler: F) -> MethodRouter
where
    F: Fn(Ctx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoResponse + 'static,
{
    MethodRouter::new().put(handler)
}

pub fn delete<F, Fut, R>(handler: F) -> MethodRouter
where
    F: Fn(Ctx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoResponse + 'static,
{
    MethodRouter::new().delete(handler)
}

pub fn patch<F, Fut, R>(handler: F) -> MethodRouter
where
    F: Fn(Ctx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoResponse + 'static,
{
    MethodRouter::new().patch(handler)
}

pub fn options<F, Fut, R>(handler: F) -> MethodRouter
where
    F: Fn(Ctx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoResponse + 'static,
{
    MethodRouter::new().options(handler)
}

pub fn head<F, Fut, R>(handler: F) -> MethodRouter
where
    F: Fn(Ctx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoResponse + 'static,
{
    MethodRouter::new().head(handler)
}

pub fn any<F, Fut, R>(handler: F) -> MethodRouter
where
    F: Fn(Ctx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoResponse + 'static,
{
    MethodRouter::new().any(handler)
}
