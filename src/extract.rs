use bytes::Bytes;
use http::{HeaderMap, Method};
use serde::de::DeserializeOwned;
use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;

use crate::context::Ctx;
use crate::response::{Json, KilatError};

/// Synchronous extractor from request parts (Axum `FromRequestParts` parity).
pub trait FromRequestParts: Sized {
    fn from_request_parts(ctx: &Ctx) -> Result<Self, KilatError>;
}

/// Asynchronous extractor that may consume the request body (Axum `FromRequest` parity).
pub trait FromRequest: Sized {
    fn from_request<'a>(
        ctx: &'a mut Ctx,
    ) -> Pin<Box<dyn Future<Output = Result<Self, KilatError>> + Send + 'a>>;
}

/// Path parameter extractor (`Path<T>`) for single dynamic segment (e.g., `Path<u64>`, `Path<String>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Path<T>(pub T);

impl<T: FromStr> FromRequestParts for Path<T> {
    fn from_request_parts(ctx: &Ctx) -> Result<Self, KilatError> {
        let (_, val) = ctx
            .raw_params()
            .first()
            .ok_or_else(|| KilatError::bad_request("missing path parameter"))?;
        val.parse::<T>()
            .map(Path)
            .map_err(|_| KilatError::bad_request("invalid path parameter"))
    }
}

/// Named path parameters map (`PathMap`) for multi-parameter routes.
#[derive(Debug, Clone)]
pub struct PathMap(pub std::collections::HashMap<String, String>);

impl FromRequestParts for PathMap {
    fn from_request_parts(ctx: &Ctx) -> Result<Self, KilatError> {
        Ok(PathMap(ctx.raw_params().iter().cloned().collect()))
    }
}

/// Typed query string extractor (`Query<T>`, Axum parity).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query<T>(pub T);

impl<T: DeserializeOwned> FromRequestParts for Query<T> {
    fn from_request_parts(ctx: &Ctx) -> Result<Self, KilatError> {
        ctx.query_as::<T>().map(Query)
    }
}

/// Raw query string extractor (`RawQuery`, Axum parity).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawQuery(pub Option<String>);

impl FromRequestParts for RawQuery {
    fn from_request_parts(ctx: &Ctx) -> Result<Self, KilatError> {
        if ctx.raw_query.is_empty() {
            Ok(RawQuery(None))
        } else {
            Ok(RawQuery(Some(ctx.raw_query.clone())))
        }
    }
}

/// Shared application state extractor (`State<S>`, Axum parity).
#[derive(Debug, Clone)]
pub struct State<S>(pub S);

impl<S: Clone + Send + Sync + 'static> FromRequestParts for State<S> {
    fn from_request_parts(ctx: &Ctx) -> Result<Self, KilatError> {
        ctx.state::<S>()
            .cloned()
            .map(State)
            .ok_or_else(|| KilatError::internal("application state not configured for requested type"))
    }
}

/// Per-request typed extension extractor (`Extension<T>`, Axum parity).
#[derive(Debug, Clone)]
pub struct Extension<T>(pub T);

impl<T: Clone + Send + Sync + 'static> FromRequestParts for Extension<T> {
    fn from_request_parts(ctx: &Ctx) -> Result<Self, KilatError> {
        ctx.extensions
            .get::<T>()
            .cloned()
            .map(Extension)
            .ok_or_else(|| KilatError::internal("request extension not found"))
    }
}

impl FromRequestParts for HeaderMap {
    fn from_request_parts(ctx: &Ctx) -> Result<Self, KilatError> {
        Ok(ctx.headers.clone())
    }
}

impl FromRequestParts for Method {
    fn from_request_parts(ctx: &Ctx) -> Result<Self, KilatError> {
        Ok(ctx.method.clone())
    }
}

impl<T: FromRequestParts> FromRequestParts for Option<T> {
    fn from_request_parts(ctx: &Ctx) -> Result<Self, KilatError> {
        Ok(T::from_request_parts(ctx).ok())
    }
}

/// URL-encoded form extractor & response wrapper (`Form<T>`, Axum parity).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Form<T>(pub T);

impl<T: DeserializeOwned + Send + 'static> FromRequest for Form<T> {
    fn from_request<'a>(
        ctx: &'a mut Ctx,
    ) -> Pin<Box<dyn Future<Output = Result<Self, KilatError>> + Send + 'a>> {
        Box::pin(async move { ctx.form::<T>().await.map(Form) })
    }
}

impl<T: DeserializeOwned + Send + 'static> FromRequest for Json<T> {
    fn from_request<'a>(
        ctx: &'a mut Ctx,
    ) -> Pin<Box<dyn Future<Output = Result<Self, KilatError>> + Send + 'a>> {
        Box::pin(async move { ctx.json_body::<T>().await.map(Json) })
    }
}

impl FromRequest for Bytes {
    fn from_request<'a>(
        ctx: &'a mut Ctx,
    ) -> Pin<Box<dyn Future<Output = Result<Self, KilatError>> + Send + 'a>> {
        Box::pin(async move { ctx.body_bytes().await })
    }
}

impl FromRequest for String {
    fn from_request<'a>(
        ctx: &'a mut Ctx,
    ) -> Pin<Box<dyn Future<Output = Result<Self, KilatError>> + Send + 'a>> {
        Box::pin(async move {
            let bytes = ctx.body_bytes().await?;
            String::from_utf8(bytes.to_vec())
                .map_err(|e| KilatError::bad_request(format!("invalid UTF-8 body: {e}")))
        })
    }
}
