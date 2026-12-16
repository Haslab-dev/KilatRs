//! Lightweight CBOR-RPC server, client, and codec over `application/cbor`.

use crate::app::Kilat;
use crate::context::Ctx;
use crate::iot::cbor::{decode as cbor_decode, encode as cbor_encode, CborValue};
use crate::routing::post;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::{BodyExt, Full};
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub type RpcFuture = Pin<Box<dyn Future<Output = Result<CborValue, CborRpcError>> + Send>>;
pub type RpcHandler = Arc<dyn Fn(CborValue) -> RpcFuture + Send + Sync>;

/// Error returned by CBOR-RPC handlers or transport/codec operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CborRpcError {
    pub code: i64,
    pub message: String,
}

impl CborRpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn parse_error(msg: impl Into<String>) -> Self {
        Self::new(-32700, msg)
    }

    pub fn invalid_request(msg: impl Into<String>) -> Self {
        Self::new(-32600, msg)
    }

    pub fn method_not_found(msg: impl Into<String>) -> Self {
        Self::new(-32601, msg)
    }

    pub fn invalid_params(msg: impl Into<String>) -> Self {
        Self::new(-32602, msg)
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(-32603, msg)
    }
}

impl fmt::Display for CborRpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CBOR-RPC error ({}): {}", self.code, self.message)
    }
}

impl std::error::Error for CborRpcError {}

impl From<String> for CborRpcError {
    fn from(message: String) -> Self {
        Self::internal(message)
    }
}

/// Decoded CBOR-RPC request `{ id, method, params }`.
#[derive(Debug, Clone, PartialEq)]
pub struct CborRpcRequest {
    pub id: CborValue,
    pub method: String,
    pub params: CborValue,
}

/// Encode a CBOR-RPC request `{ id, method, params }`.
pub fn encode_rpc_request(id: CborValue, method: &str, params: CborValue) -> Vec<u8> {
    let payload = CborValue::Map(vec![
        ("id".to_string(), id),
        ("method".to_string(), CborValue::Text(method.to_string())),
        ("params".to_string(), params),
    ]);
    cbor_encode(&payload)
}

/// Decode a CBOR-RPC request `{ id, method, params }`.
pub fn decode_rpc_request(bytes: &[u8]) -> Result<CborRpcRequest, CborRpcError> {
    let val = cbor_decode(bytes).map_err(CborRpcError::parse_error)?;
    let CborValue::Map(entries) = val else {
        return Err(CborRpcError::invalid_request("CBOR-RPC request must be a map"));
    };

    let mut id = CborValue::Null;
    let mut method: Option<String> = None;
    let mut params = CborValue::Null;

    for (k, v) in entries {
        match k.as_str() {
            "id" => id = v,
            "method" => {
                if let CborValue::Text(m) = v {
                    method = Some(m);
                } else {
                    return Err(CborRpcError::invalid_request("'method' must be a string"));
                }
            }
            "params" => params = v,
            _ => {}
        }
    }

    let Some(method) = method else {
        return Err(CborRpcError::invalid_request("missing 'method' field"));
    };

    Ok(CborRpcRequest { id, method, params })
}

/// Encode a CBOR-RPC response `{ id, result }` or `{ id, error: { code, message } }`.
pub fn encode_rpc_response(
    id: CborValue,
    result: Result<CborValue, CborRpcError>,
) -> Vec<u8> {
    let body = match result {
        Ok(res) => CborValue::Map(vec![
            ("id".to_string(), id),
            ("result".to_string(), res),
        ]),
        Err(err) => CborValue::Map(vec![
            ("id".to_string(), id),
            (
                "error".to_string(),
                CborValue::Map(vec![
                    ("code".to_string(), CborValue::Negative(err.code)),
                    ("message".to_string(), CborValue::Text(err.message)),
                ]),
            ),
        ]),
    };
    cbor_encode(&body)
}

/// Decode a CBOR-RPC response `{ id, result }` or `{ id, error }`.
pub fn decode_rpc_response(
    bytes: &[u8],
) -> Result<(CborValue, Result<CborValue, CborRpcError>), CborRpcError> {
    let val = cbor_decode(bytes).map_err(CborRpcError::parse_error)?;
    let CborValue::Map(entries) = val else {
        return Err(CborRpcError::parse_error("CBOR-RPC response must be a map"));
    };

    let mut id = CborValue::Null;
    let mut result: Option<CborValue> = None;
    let mut error: Option<CborRpcError> = None;

    for (k, v) in entries {
        match k.as_str() {
            "id" => id = v,
            "result" => result = Some(v),
            "error" => {
                if let CborValue::Map(err_map) = v {
                    let mut code = -32603i64;
                    let mut message = String::from("unknown error");
                    for (ek, ev) in err_map {
                        match ek.as_str() {
                            "code" => match ev {
                                CborValue::Negative(n) => code = n,
                                CborValue::Unsigned(n) => code = n as i64,
                                _ => {}
                            },
                            "message" => {
                                if let CborValue::Text(m) = ev {
                                    message = m;
                                }
                            }
                            _ => {}
                        }
                    }
                    error = Some(CborRpcError::new(code, message));
                }
            }
            _ => {}
        }
    }

    if let Some(err) = error {
        Ok((id, Err(err)))
    } else if let Some(res) = result {
        Ok((id, Ok(res)))
    } else {
        Err(CborRpcError::parse_error(
            "CBOR-RPC response missing both 'result' and 'error'",
        ))
    }
}

/// Lightweight CBOR-RPC server mountable onto a [`Kilat`] router.
#[derive(Clone, Default)]
pub struct CborRpcServer {
    handlers: Arc<RwLock<HashMap<String, RpcHandler>>>,
}

impl CborRpcServer {
    /// Create a new [`CborRpcServer`].
    pub fn new() -> Self {
        Self {
            handlers: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Register an async RPC method handler.
    pub fn register<F, Fut>(&self, method: impl Into<String>, handler: F) -> &Self
    where
        F: Fn(CborValue) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<CborValue, CborRpcError>> + Send + 'static,
    {
        let wrapped: RpcHandler = Arc::new(move |params| Box::pin(handler(params)));
        self.handlers
            .write()
            .unwrap()
            .insert(method.into(), wrapped);
        self
    }

    /// Build a [`Kilat`] router exposing `POST /` accepting and returning `application/cbor`.
    pub fn router(&self) -> Kilat {
        let handlers = Arc::clone(&self.handlers);
        Kilat::new().route(
            "/",
            post(move |mut ctx: Ctx| {
                let handlers = Arc::clone(&handlers);
                async move {
                    let body = match ctx.body_bytes().await {
                        Ok(b) => b,
                        Err(e) => {
                            let bytes = encode_rpc_response(
                                CborValue::Null,
                                Err(CborRpcError::invalid_request(e.message)),
                            );
                            return cbor_response(StatusCode::BAD_REQUEST, bytes);
                        }
                    };

                    let req = match decode_rpc_request(&body) {
                        Ok(r) => r,
                        Err(err) => {
                            let bytes = encode_rpc_response(CborValue::Null, Err(err));
                            return cbor_response(StatusCode::BAD_REQUEST, bytes);
                        }
                    };

                    let handler = { handlers.read().unwrap().get(&req.method).cloned() };
                    let outcome = match handler {
                        Some(h) => h(req.params).await,
                        None => Err(CborRpcError::method_not_found(format!(
                            "method '{}' not found",
                            req.method
                        ))),
                    };

                    let bytes = encode_rpc_response(req.id, outcome);
                    cbor_response(StatusCode::OK, bytes)
                }
            }),
        )
    }
}

fn cbor_response(status: StatusCode, bytes: Vec<u8>) -> crate::response::KilatResponse {
    let mut res = http::Response::new(Full::new(Bytes::from(bytes)));
    *res.status_mut() = status;
    res.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/cbor"),
    );
    res
}

/// Lightweight CBOR-RPC client supporting both in-memory `Kilat::oneshot` and TCP HTTP/1.1 calls.
#[derive(Debug, Clone)]
pub struct CborRpcClient {
    addr: String,
    path: String,
    next_id: Arc<AtomicU64>,
}

impl CborRpcClient {
    /// Create a client targeting `addr` (e.g., `"127.0.0.1:3000"`) and `path` (e.g., `"/rpc"`).
    pub fn new(addr: impl Into<String>, path: impl Into<String>) -> Self {
        let mut path = path.into();
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        Self {
            addr: addr.into(),
            path,
            next_id: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Execute an in-memory CBOR-RPC call against a [`Kilat`] router via `oneshot`.
    pub async fn call_oneshot(
        app: &Arc<Kilat>,
        path: &str,
        method: &str,
        params: CborValue,
    ) -> Result<CborValue, CborRpcError> {
        let payload = encode_rpc_request(CborValue::Unsigned(1), method, params);
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/cbor"),
        );
        let res = app
            .oneshot(Method::POST, path, headers, Some(Bytes::from(payload)))
            .await;
        let bytes = res
            .into_body()
            .collect()
            .await
            .map_err(|e| CborRpcError::internal(e.to_string()))?
            .to_bytes();
        let (_, outcome) = decode_rpc_response(&bytes)?;
        outcome
    }

    /// Execute a CBOR-RPC call over a raw TCP HTTP/1.1 connection to `self.addr`.
    pub async fn call(&self, method: &str, params: CborValue) -> Result<CborValue, CborRpcError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let body = encode_rpc_request(CborValue::Unsigned(id), method, params);

        let mut stream = TcpStream::connect(&self.addr)
            .await
            .map_err(|e| CborRpcError::internal(format!("connect error: {e}")))?;

        let req_head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.path,
            self.addr,
            body.len()
        );
        stream
            .write_all(req_head.as_bytes())
            .await
            .map_err(|e| CborRpcError::internal(format!("write error: {e}")))?;
        stream
            .write_all(&body)
            .await
            .map_err(|e| CborRpcError::internal(format!("write error: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| CborRpcError::internal(format!("flush error: {e}")))?;

        let mut raw = Vec::new();
        stream
            .read_to_end(&mut raw)
            .await
            .map_err(|e| CborRpcError::internal(format!("read error: {e}")))?;

        let Some(split_pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err(CborRpcError::parse_error("malformed HTTP response"));
        };
        let resp_body = &raw[split_pos + 4..];
        let (_, outcome) = decode_rpc_response(resp_body)?;
        outcome
    }
}
