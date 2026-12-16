//! Pure-Rust RFC 6455 WebSocket handshake & binary frame codec for MQTT over WebSockets.

use crate::app::Kilat;
use crate::context::Ctx;
use crate::iot::mqtt::{handle_client, BrokerInner, MqttBroker};
use crate::response::{IntoResponse, Json};
use crate::routing::get;
use bytes::Bytes;
use http::{HeaderName, HeaderValue, StatusCode};
use http_body_util::Full;
use hyper_util::rt::TokioIo;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// RFC 6455 WebSocket frame opcodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsOpcode {
    Continuation = 0x0,
    Text = 0x1,
    Binary = 0x2,
    Close = 0x8,
    Ping = 0x9,
    Pong = 0xA,
}

impl WsOpcode {
    fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            0x0 => Ok(Self::Continuation),
            0x1 => Ok(Self::Text),
            0x2 => Ok(Self::Binary),
            0x8 => Ok(Self::Close),
            0x9 => Ok(Self::Ping),
            0xA => Ok(Self::Pong),
            _ => Err(format!("unsupported WebSocket opcode: 0x{v:02x}")),
        }
    }
}

/// Decoded RFC 6455 WebSocket frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsFrame {
    pub fin: bool,
    pub opcode: WsOpcode,
    pub payload: Vec<u8>,
}

/// Compute RFC 6455 `Sec-WebSocket-Accept` from `Sec-WebSocket-Key`.
pub fn compute_accept_key(sec_websocket_key: &str) -> String {
    let mut input = Vec::with_capacity(sec_websocket_key.len() + WS_GUID.len());
    input.extend_from_slice(sec_websocket_key.trim().as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let digest = sha1(&input);
    base64_encode(&digest)
}

/// Encode a WebSocket frame. Server-to-client frames should pass `mask: None`;
/// client-to-server frames should pass `mask: Some([..])`.
pub fn encode_frame(opcode: WsOpcode, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(14 + len);
    out.push(0x80 | (opcode as u8));

    let mask_bit = if mask.is_some() { 0x80 } else { 0x00 };
    if len <= 125 {
        out.push(mask_bit | (len as u8));
    } else if len <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }

    if let Some(m) = mask {
        out.extend_from_slice(&m);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ m[i % 4]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

/// Decode a single RFC 6455 WebSocket frame from `buf`.
///
/// Returns `Ok(None)` if `buf` does not yet contain a complete frame.
pub fn decode_frame(buf: &[u8]) -> Result<Option<(WsFrame, usize)>, String> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let b0 = buf[0];
    let b1 = buf[1];
    let fin = (b0 & 0x80) != 0;
    let opcode = WsOpcode::from_u8(b0 & 0x0f)?;
    let masked = (b1 & 0x80) != 0;
    let mut pos = 2usize;

    let payload_len: usize = match b1 & 0x7f {
        n @ 0..=125 => n as usize,
        126 => {
            if buf.len() < pos + 2 {
                return Ok(None);
            }
            let v = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
            pos += 2;
            v
        }
        127 => {
            if buf.len() < pos + 8 {
                return Ok(None);
            }
            let v = u64::from_be_bytes([
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
                buf[pos + 4],
                buf[pos + 5],
                buf[pos + 6],
                buf[pos + 7],
            ]) as usize;
            pos += 8;
            v
        }
        _ => unreachable!(),
    };

    let mask_key = if masked {
        if buf.len() < pos + 4 {
            return Ok(None);
        }
        let m = [buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]];
        pos += 4;
        Some(m)
    } else {
        None
    };

    if buf.len() < pos + payload_len {
        return Ok(None);
    }

    let mut payload = buf[pos..pos + payload_len].to_vec();
    if let Some(m) = mask_key {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i % 4];
        }
    }

    Ok(Some((
        WsFrame {
            fin,
            opcode,
            payload,
        },
        pos + payload_len,
    )))
}

impl MqttBroker {
    /// Build a [`Kilat`] router that upgrades WebSocket connections (`GET /`) into
    /// full two-way MQTT v3.1.1 broker sessions (e.g., `.nest("/mqtt", broker.ws_router())`).
    pub fn ws_router(&self) -> Kilat {
        let broker_inner = self.inner();
        Kilat::new().route(
            "/",
            get(move |mut ctx: Ctx| {
                let inner = Arc::clone(&broker_inner);
                async move {
                    let is_ws = ctx
                        .header("upgrade")
                        .map(|v| v.eq_ignore_ascii_case("websocket"))
                        .unwrap_or(false);
                    let Some(ws_key) = ctx.header("sec-websocket-key").map(|s| s.to_string()) else {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({ "error": "missing Sec-WebSocket-Key header" })),
                        )
                            .into_response();
                    };
                    if !is_ws || ws_key.trim().is_empty() {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({ "error": "expected WebSocket upgrade request" })),
                        )
                            .into_response();
                    }

                    let accept = compute_accept_key(&ws_key);
                    let subprotocol = ctx.header("sec-websocket-protocol").and_then(|hdr| {
                        hdr.split(',')
                            .map(|s| s.trim())
                            .find(|p| *p == "mqtt" || *p == "mqttv3.1")
                            .map(|s| s.to_string())
                    });

                    if let Some(on_upgrade) = ctx.extensions.remove::<hyper::upgrade::OnUpgrade>() {
                        tokio::spawn(async move {
                            if let Ok(upgraded) = on_upgrade.await {
                                let io = TokioIo::new(upgraded);
                                let _ = serve_ws_mqtt(inner, io).await;
                            }
                        });
                    }

                    let mut res = http::Response::new(Full::new(Bytes::new()));
                    *res.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                    let headers = res.headers_mut();
                    headers.insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
                    headers.insert(http::header::CONNECTION, HeaderValue::from_static("Upgrade"));
                    if let Ok(val) = HeaderValue::from_str(&accept) {
                        headers.insert(
                            HeaderName::from_static("sec-websocket-accept"),
                            val,
                        );
                    }
                    if let Some(proto) = subprotocol {
                        if let Ok(val) = HeaderValue::from_str(&proto) {
                            headers.insert(
                                HeaderName::from_static("sec-websocket-protocol"),
                                val,
                            );
                        }
                    }
                    res
                }
            }),
        )
    }
}

async fn serve_ws_mqtt<S>(inner: Arc<BrokerInner>, ws_stream: S) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mqtt_side, bridge_side) = tokio::io::duplex(64 * 1024);
    let (mut ws_read, mut ws_write) = tokio::io::split(ws_stream);
    let (mut bridge_read, mut bridge_write) = tokio::io::split(bridge_side);

    let (ws_out_tx, mut ws_out_rx) = mpsc::unbounded_channel::<Vec<u8>>();

    // Spawn the standard MQTT v3.1.1 broker session over the duplex pipe
    let broker_task = tokio::spawn(async move {
        let _ = handle_client(inner, mqtt_side).await;
    });

    // Forward MQTT broker output -> WebSocket binary frames
    let ws_out_tx_mqtt = ws_out_tx.clone();
    let mqtt_to_ws = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            match bridge_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let frame = encode_frame(WsOpcode::Binary, &buf[..n], None);
                    if ws_out_tx_mqtt.send(frame).is_err() {
                        break;
                    }
                }
            }
        }
    });

    // Write queued WebSocket frames to the socket
    let ws_writer = tokio::spawn(async move {
        while let Some(frame_bytes) = ws_out_rx.recv().await {
            if ws_write.write_all(&frame_bytes).await.is_err() {
                break;
            }
            let _ = ws_write.flush().await;
        }
    });

    // Read incoming WebSocket frames -> MQTT broker input
    let mut read_buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    loop {
        let mut closed = false;
        while let Some((frame, consumed)) = decode_frame(&read_buf)? {
            read_buf.drain(..consumed);
            match frame.opcode {
                WsOpcode::Binary | WsOpcode::Continuation => {
                    if bridge_write.write_all(&frame.payload).await.is_err() {
                        closed = true;
                        break;
                    }
                }
                WsOpcode::Ping => {
                    let pong = encode_frame(WsOpcode::Pong, &frame.payload, None);
                    let _ = ws_out_tx.send(pong);
                }
                WsOpcode::Close => {
                    let close_frame = encode_frame(WsOpcode::Close, &[], None);
                    let _ = ws_out_tx.send(close_frame);
                    closed = true;
                    break;
                }
                WsOpcode::Text | WsOpcode::Pong => {}
            }
        }
        if closed {
            break;
        }
        let n = ws_read
            .read(&mut tmp)
            .await
            .map_err(|e| format!("ws read error: {e}"))?;
        if n == 0 {
            break;
        }
        read_buf.extend_from_slice(&tmp[..n]);
    }

    let _ = bridge_write.shutdown().await;
    drop(ws_out_tx);
    let _ = mqtt_to_ws.await;
    let _ = ws_writer.await;
    let _ = broker_task.await;
    Ok(())
}

/// Pure-Rust SHA-1 (RFC 3174) used solely for RFC 6455 `Sec-WebSocket-Accept`.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() + 8) % 64 != 0 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
