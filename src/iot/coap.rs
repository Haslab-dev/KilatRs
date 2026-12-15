//! Pure-Rust RFC 7252 CoAP packet codec and async UDP router.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use tokio::net::UdpSocket;

/// CoAP Option number for `Observe` (RFC 7641).
pub const OPT_OBSERVE: u16 = 6;
/// CoAP Option number for `Uri-Path` (RFC 7252).
pub const OPT_URI_PATH: u16 = 11;
/// CoAP Option number for `Content-Format` (RFC 7252).
pub const OPT_CONTENT_FORMAT: u16 = 12;
/// CoAP Option number for `Uri-Query` (RFC 7252).
pub const OPT_URI_QUERY: u16 = 15;

/// CoAP Content-Format `application/json` (50).
pub const CONTENT_FORMAT_JSON: u16 = 50;
/// CoAP Content-Format `application/cbor` (60).
pub const CONTENT_FORMAT_CBOR: u16 = 60;
/// CoAP Content-Format `text/plain; charset=utf-8` (0).
pub const CONTENT_FORMAT_TEXT: u16 = 0;

/// CoAP message type (2-bit header field).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CoapType {
    /// Confirmable (0)
    Con = 0,
    /// Non-confirmable (1)
    Non = 1,
    /// Acknowledgement (2)
    Ack = 2,
    /// Reset (3)
    Rst = 3,
}

impl CoapType {
    pub fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            0 => Ok(CoapType::Con),
            1 => Ok(CoapType::Non),
            2 => Ok(CoapType::Ack),
            3 => Ok(CoapType::Rst),
            _ => Err(format!("invalid CoAP message type: {v}")),
        }
    }
}

/// CoAP request/response code (`class.detail`, e.g., `0.01` GET, `2.05` Content).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CoapCode(pub u8, pub u8);

impl CoapCode {
    pub const EMPTY: Self = Self(0, 0);
    pub const GET: Self = Self(0, 1);
    pub const POST: Self = Self(0, 2);
    pub const PUT: Self = Self(0, 3);
    pub const DELETE: Self = Self(0, 4);

    pub const CREATED: Self = Self(2, 1);
    pub const CHANGED: Self = Self(2, 4);
    pub const CONTENT: Self = Self(2, 5);

    pub const NOT_FOUND: Self = Self(4, 4);
    pub const INTERNAL_SERVER_ERROR: Self = Self(5, 0);

    /// Decode from the 8-bit wire code byte.
    pub fn from_byte(b: u8) -> Self {
        Self(b >> 5, b & 0x1f)
    }

    /// Encode into the 8-bit wire code byte.
    pub fn to_byte(self) -> u8 {
        ((self.0 & 0x07) << 5) | (self.1 & 0x1f)
    }
}

/// A single CoAP option (number + raw value bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoapOption {
    pub number: u16,
    pub value: Vec<u8>,
}

/// A decoded or encodable RFC 7252 CoAP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoapPacket {
    pub msg_type: CoapType,
    pub code: CoapCode,
    pub message_id: u16,
    pub token: Vec<u8>,
    pub options: Vec<CoapOption>,
    pub payload: Vec<u8>,
}

impl CoapPacket {
    /// Encode this packet into RFC 7252 CoAP wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let tkl = self.token.len().min(8) as u8;
        let mut out = Vec::with_capacity(16 + self.payload.len());

        let byte0 = (1u8 << 6) | ((self.msg_type as u8) << 4) | tkl;
        out.push(byte0);
        out.push(self.code.to_byte());
        out.extend_from_slice(&self.message_id.to_be_bytes());
        out.extend_from_slice(&self.token[..tkl as usize]);

        let mut sorted = self.options.clone();
        sorted.sort_by_key(|o| o.number);

        let mut prev_num = 0u16;
        for opt in sorted {
            let delta = opt.number.saturating_sub(prev_num);
            prev_num = opt.number;
            let len = opt.value.len();

            let (d_nib, d_ext) = encode_opt_ext(delta as usize);
            let (l_nib, l_ext) = encode_opt_ext(len);
            out.push((d_nib << 4) | l_nib);
            out.extend_from_slice(&d_ext);
            out.extend_from_slice(&l_ext);
            out.extend_from_slice(&opt.value);
        }

        if !self.payload.is_empty() {
            out.push(0xff);
            out.extend_from_slice(&self.payload);
        }

        out
    }

    /// Decode an RFC 7252 CoAP packet from wire bytes.
    pub fn decode(buf: &[u8]) -> Result<Self, String> {
        if buf.len() < 4 {
            return Err("CoAP packet shorter than 4-byte header".to_string());
        }
        let ver = buf[0] >> 6;
        if ver != 1 {
            return Err(format!("unsupported CoAP version: {ver}"));
        }
        let msg_type = CoapType::from_u8((buf[0] >> 4) & 0x03)?;
        let tkl = (buf[0] & 0x0f) as usize;
        if tkl > 8 {
            return Err(format!("invalid CoAP token length: {tkl}"));
        }
        let code = CoapCode::from_byte(buf[1]);
        let message_id = u16::from_be_bytes([buf[2], buf[3]]);

        let mut pos = 4;
        if buf.len() < pos + tkl {
            return Err("truncated CoAP token".to_string());
        }
        let token = buf[pos..pos + tkl].to_vec();
        pos += tkl;

        let mut options = Vec::new();
        let mut current_num = 0u16;
        let mut payload = Vec::new();

        while pos < buf.len() {
            let byte = buf[pos];
            if byte == 0xff {
                pos += 1;
                if pos >= buf.len() {
                    return Err("CoAP payload marker 0xFF with empty payload".to_string());
                }
                payload = buf[pos..].to_vec();
                break;
            }
            pos += 1;

            let d_nib = byte >> 4;
            let l_nib = byte & 0x0f;
            let delta = decode_opt_ext(d_nib, buf, &mut pos)?;
            let len = decode_opt_ext(l_nib, buf, &mut pos)?;

            current_num = current_num
                .checked_add(delta as u16)
                .ok_or_else(|| "CoAP option number overflow".to_string())?;

            if buf.len().saturating_sub(pos) < len {
                return Err("truncated CoAP option value".to_string());
            }
            let value = buf[pos..pos + len].to_vec();
            pos += len;
            options.push(CoapOption {
                number: current_num,
                value,
            });
        }

        Ok(Self {
            msg_type,
            code,
            message_id,
            token,
            options,
            payload,
        })
    }

    /// Reconstruct the normalized URI path from `Uri-Path` options (e.g., `"/sensors/temp-1"`).
    pub fn uri_path(&self) -> String {
        let segments: Vec<String> = self
            .options
            .iter()
            .filter(|o| o.number == OPT_URI_PATH)
            .filter_map(|o| std::str::from_utf8(&o.value).ok().map(str::to_string))
            .collect();
        if segments.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", segments.join("/"))
        }
    }

    /// Extract all `Uri-Query` option strings.
    pub fn uri_queries(&self) -> Vec<String> {
        self.options
            .iter()
            .filter(|o| o.number == OPT_URI_QUERY)
            .filter_map(|o| std::str::from_utf8(&o.value).ok().map(str::to_string))
            .collect()
    }

    /// Extract the `Content-Format` option value if present.
    pub fn content_format(&self) -> Option<u16> {
        self.options
            .iter()
            .find(|o| o.number == OPT_CONTENT_FORMAT)
            .map(|o| decode_uint(&o.value) as u16)
    }

    /// Extract the `Observe` option value if present.
    pub fn observe(&self) -> Option<u32> {
        self.options
            .iter()
            .find(|o| o.number == OPT_OBSERVE)
            .map(|o| decode_uint(&o.value))
    }
}

fn encode_opt_ext(val: usize) -> (u8, Vec<u8>) {
    if val < 13 {
        (val as u8, Vec::new())
    } else if val < 269 {
        (13, vec![(val - 13) as u8])
    } else {
        (14, ((val - 269) as u16).to_be_bytes().to_vec())
    }
}

fn decode_opt_ext(nibble: u8, buf: &[u8], pos: &mut usize) -> Result<usize, String> {
    match nibble {
        0..=12 => Ok(nibble as usize),
        13 => {
            if *pos >= buf.len() {
                return Err("truncated CoAP extended option".to_string());
            }
            let v = buf[*pos] as usize + 13;
            *pos += 1;
            Ok(v)
        }
        14 => {
            if buf.len().saturating_sub(*pos) < 2 {
                return Err("truncated CoAP extended option".to_string());
            }
            let v = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]) as usize + 269;
            *pos += 2;
            Ok(v)
        }
        _ => Err("reserved CoAP option nibble 15".to_string()),
    }
}

fn encode_uint(v: u16) -> Vec<u8> {
    if v == 0 {
        Vec::new()
    } else if v <= u8::MAX as u16 {
        vec![v as u8]
    } else {
        v.to_be_bytes().to_vec()
    }
}

fn decode_uint(bytes: &[u8]) -> u32 {
    let mut val = 0u32;
    for &b in bytes {
        val = (val << 8) | (b as u32);
    }
    val
}

/// Incoming CoAP request passed to [`CoapRouter`] handlers.
#[derive(Debug, Clone)]
pub struct CoapRequest {
    pub msg_type: CoapType,
    pub code: CoapCode,
    pub message_id: u16,
    pub token: Vec<u8>,
    pub path: String,
    pub query: Vec<String>,
    pub params: HashMap<String, String>,
    pub content_format: Option<u16>,
    pub observe: Option<u32>,
    pub payload: Vec<u8>,
    pub peer_addr: SocketAddr,
}

impl CoapRequest {
    /// Get a matched `:param` path parameter by name.
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params.get(name).map(String::as_str)
    }
}

/// Outgoing CoAP response returned by [`CoapRouter`] handlers.
#[derive(Debug, Clone)]
pub struct CoapResponse {
    pub code: CoapCode,
    pub content_format: Option<u16>,
    pub payload: Vec<u8>,
}

impl CoapResponse {
    /// `2.05 Content` response with raw bytes.
    pub fn ok(payload: impl Into<Vec<u8>>) -> Self {
        Self {
            code: CoapCode::CONTENT,
            content_format: None,
            payload: payload.into(),
        }
    }

    /// `2.05 Content` response with `text/plain` content format.
    pub fn text(body: impl Into<String>) -> Self {
        Self {
            code: CoapCode::CONTENT,
            content_format: Some(CONTENT_FORMAT_TEXT),
            payload: body.into().into_bytes(),
        }
    }

    /// `2.05 Content` response with `application/json` content format.
    pub fn json(value: &serde_json::Value) -> Self {
        Self {
            code: CoapCode::CONTENT,
            content_format: Some(CONTENT_FORMAT_JSON),
            payload: serde_json::to_vec(value).unwrap_or_default(),
        }
    }

    /// `2.01 Created` response.
    pub fn created(payload: impl Into<Vec<u8>>) -> Self {
        Self {
            code: CoapCode::CREATED,
            content_format: None,
            payload: payload.into(),
        }
    }

    /// `2.04 Changed` response.
    pub fn changed(payload: impl Into<Vec<u8>>) -> Self {
        Self {
            code: CoapCode::CHANGED,
            content_format: None,
            payload: payload.into(),
        }
    }

    /// `4.04 Not Found` response.
    pub fn not_found() -> Self {
        Self {
            code: CoapCode::NOT_FOUND,
            content_format: Some(CONTENT_FORMAT_TEXT),
            payload: b"Not Found".to_vec(),
        }
    }

    /// `5.00 Internal Server Error` response.
    pub fn error(msg: impl Into<String>) -> Self {
        Self {
            code: CoapCode::INTERNAL_SERVER_ERROR,
            content_format: Some(CONTENT_FORMAT_TEXT),
            payload: msg.into().into_bytes(),
        }
    }
}

type BoxFuture = Pin<Box<dyn Future<Output = CoapResponse> + Send>>;
type CoapHandler = Arc<dyn Fn(CoapRequest) -> BoxFuture + Send + Sync>;

#[derive(Clone)]
struct CoapRoute {
    code: CoapCode,
    pattern: String,
    handler: CoapHandler,
}

/// Async CoAP over UDP router supporting `GET`, `POST`, `PUT`, `DELETE` and `:param` path matching.
#[derive(Clone, Default)]
pub struct CoapRouter {
    routes: Vec<CoapRoute>,
}

impl CoapRouter {
    /// Create an empty [`CoapRouter`].
    pub fn new() -> Self {
        Self { routes: Vec::new() }
    }

    /// Register a CoAP `GET` (`0.01`) route.
    pub fn get<F, Fut>(self, pattern: &str, handler: F) -> Self
    where
        F: Fn(CoapRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = CoapResponse> + Send + 'static,
    {
        self.route(CoapCode::GET, pattern, handler)
    }

    /// Register a CoAP `POST` (`0.02`) route.
    pub fn post<F, Fut>(self, pattern: &str, handler: F) -> Self
    where
        F: Fn(CoapRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = CoapResponse> + Send + 'static,
    {
        self.route(CoapCode::POST, pattern, handler)
    }

    /// Register a CoAP `PUT` (`0.03`) route.
    pub fn put<F, Fut>(self, pattern: &str, handler: F) -> Self
    where
        F: Fn(CoapRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = CoapResponse> + Send + 'static,
    {
        self.route(CoapCode::PUT, pattern, handler)
    }

    /// Register a CoAP `DELETE` (`0.04`) route.
    pub fn delete<F, Fut>(self, pattern: &str, handler: F) -> Self
    where
        F: Fn(CoapRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = CoapResponse> + Send + 'static,
    {
        self.route(CoapCode::DELETE, pattern, handler)
    }

    fn route<F, Fut>(mut self, code: CoapCode, pattern: &str, handler: F) -> Self
    where
        F: Fn(CoapRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = CoapResponse> + Send + 'static,
    {
        let h: CoapHandler = Arc::new(move |req| Box::pin(handler(req)));
        self.routes.push(CoapRoute {
            code,
            pattern: normalize_coap_path(pattern),
            handler: h,
        });
        self
    }

    /// Serve CoAP requests on an already-bound `tokio::net::UdpSocket`.
    pub async fn serve(&self, socket: UdpSocket) -> std::io::Result<()> {
        let socket = Arc::new(socket);
        let routes = Arc::new(self.routes.clone());
        let mut buf = vec![0u8; 65535];

        loop {
            let (len, peer_addr) = socket.recv_from(&mut buf).await?;
            let packet_bytes = buf[..len].to_vec();
            let sock = socket.clone();
            let routes = routes.clone();

            tokio::spawn(async move {
                let Ok(pkt) = CoapPacket::decode(&packet_bytes) else {
                    return;
                };
                if matches!(pkt.msg_type, CoapType::Ack | CoapType::Rst) {
                    return;
                }

                let path = pkt.uri_path();
                let mut matched_handler: Option<CoapHandler> = None;
                let mut matched_params = HashMap::new();

                for route in routes.iter() {
                    if route.code == pkt.code {
                        if let Some(params) = match_coap_path(&route.pattern, &path) {
                            matched_handler = Some(route.handler.clone());
                            matched_params = params;
                            break;
                        }
                    }
                }

                let resp = if let Some(handler) = matched_handler {
                    let req = CoapRequest {
                        msg_type: pkt.msg_type,
                        code: pkt.code,
                        message_id: pkt.message_id,
                        token: pkt.token.clone(),
                        path,
                        query: pkt.uri_queries(),
                        params: matched_params,
                        content_format: pkt.content_format(),
                        observe: pkt.observe(),
                        payload: pkt.payload,
                        peer_addr,
                    };
                    handler(req).await
                } else {
                    CoapResponse::not_found()
                };

                let reply_type = match pkt.msg_type {
                    CoapType::Con => CoapType::Ack,
                    _ => CoapType::Non,
                };
                let mut options = Vec::new();
                if let Some(cf) = resp.content_format {
                    options.push(CoapOption {
                        number: OPT_CONTENT_FORMAT,
                        value: encode_uint(cf),
                    });
                }

                let reply = CoapPacket {
                    msg_type: reply_type,
                    code: resp.code,
                    message_id: pkt.message_id,
                    token: pkt.token,
                    options,
                    payload: resp.payload,
                };
                let _ = sock.send_to(&reply.encode(), peer_addr).await;
            });
        }
    }

    /// Bind a UDP socket to `addr` (e.g., `"0.0.0.0:5683"`) and serve CoAP requests.
    pub async fn listen(&self, addr: &str) -> std::io::Result<()> {
        let socket = UdpSocket::bind(addr).await?;
        self.serve(socket).await
    }
}

fn normalize_coap_path(path: &str) -> String {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        format!("/{trimmed}")
    }
}

fn match_coap_path(pattern: &str, actual: &str) -> Option<HashMap<String, String>> {
    let p_parts: Vec<&str> = pattern.trim_matches('/').split('/').filter(|s| !s.is_empty()).collect();
    let a_parts: Vec<&str> = actual.trim_matches('/').split('/').filter(|s| !s.is_empty()).collect();

    if p_parts.len() != a_parts.len() {
        return None;
    }

    let mut params = HashMap::new();
    for (p, a) in p_parts.iter().zip(a_parts.iter()) {
        if let Some(name) = p.strip_prefix(':') {
            params.insert(name.to_string(), (*a).to_string());
        } else if p != a {
            return None;
        }
    }
    Some(params)
}
