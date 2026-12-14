use crate::context::{Ctx, KilatResponse};
use http::{HeaderName, HeaderValue, Method, StatusCode};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub struct Next {
    pub(crate) middlewares: Vec<Middleware>,
    pub(crate) index: usize,
    pub(crate) final_handler: Arc<dyn Fn(Ctx) -> BoxFuture<'static, KilatResponse> + Send + Sync>,
}

impl Next {
    pub fn run(mut self, ctx: Ctx) -> BoxFuture<'static, KilatResponse> {
        if self.index < self.middlewares.len() {
            let mw = self.middlewares[self.index].clone();
            self.index += 1;
            mw(ctx, self)
        } else {
            (self.final_handler)(ctx)
        }
    }
}

pub type Middleware = Arc<dyn Fn(Ctx, Next) -> BoxFuture<'static, KilatResponse> + Send + Sync>;

/// CORS middleware.
pub fn cors() -> Middleware {
    Arc::new(|ctx: Ctx, next: Next| {
        Box::pin(async move {
            if ctx.method == Method::OPTIONS {
                let mut res = ctx.text(StatusCode::NO_CONTENT, "");
                let headers = res.headers_mut();
                headers.insert(
                    HeaderName::from_static("access-control-allow-origin"),
                    HeaderValue::from_static("*"),
                );
                headers.insert(
                    HeaderName::from_static("access-control-allow-methods"),
                    HeaderValue::from_static("GET, POST, PUT, DELETE, PATCH, OPTIONS"),
                );
                headers.insert(
                    HeaderName::from_static("access-control-allow-headers"),
                    HeaderValue::from_static("Content-Type, Authorization"),
                );
                return res;
            }
            let mut res = next.run(ctx).await;
            let headers = res.headers_mut();
            headers.insert(
                HeaderName::from_static("access-control-allow-origin"),
                HeaderValue::from_static("*"),
            );
            res
        })
    })
}

/// Request logger middleware.
pub fn logger() -> Middleware {
    Arc::new(|ctx: Ctx, next: Next| {
        Box::pin(async move {
            let method = ctx.method.clone();
            let path = ctx.path.clone();
            let start = Instant::now();
            let res = next.run(ctx).await;
            println!("{} {} ({:?})", method, path, start.elapsed());
            res
        })
    })
}
