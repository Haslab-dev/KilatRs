//! MQTT v3.1.1 wire codec, topic wildcard matcher, and async TCP broker.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc};

/// An MQTT application message delivered to subscribers, channels, or route handlers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MqttMessage {
    pub topic: String,
    pub payload: Vec<u8>,
    pub qos: u8,
    pub retain: bool,
}

/// Last Will and Testament configuration from an MQTT `CONNECT` packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WillMessage {
    pub topic: String,
    pub message: Vec<u8>,
    pub qos: u8,
    pub retain: bool,
}

/// Decoded MQTT `CONNECT` packet payload and flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectPacket {
    pub protocol_name: String,
    pub protocol_level: u8,
    pub clean_session: bool,
    pub keep_alive: u16,
    pub client_id: String,
    pub will: Option<WillMessage>,
    pub username: Option<String>,
    pub password: Option<Vec<u8>>,
}

/// MQTT v3.1.1 control packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MqttPacket {
    Connect(ConnectPacket),
    ConnAck {
        session_present: bool,
        return_code: u8,
    },
    Publish {
        dup: bool,
        qos: u8,
        retain: bool,
        topic: String,
        packet_id: Option<u16>,
        payload: Vec<u8>,
    },
    PubAck {
        packet_id: u16,
    },
    Subscribe {
        packet_id: u16,
        topics: Vec<(String, u8)>,
    },
    SubAck {
        packet_id: u16,
        return_codes: Vec<u8>,
    },
    Unsubscribe {
        packet_id: u16,
        topics: Vec<String>,
    },
    UnsubAck {
        packet_id: u16,
    },
    PingReq,
    PingResp,
    Disconnect,
}

/// Match an MQTT topic against a subscription filter supporting `+` and `#` wildcards (MQTT v3.1.1 §4.7).
pub fn match_topic(filter: &str, topic: &str) -> bool {
    if filter.is_empty() || topic.is_empty() {
        return false;
    }
    if topic.starts_with('$') && (filter.starts_with('+') || filter.starts_with('#')) {
        return false;
    }

    let filter_parts: Vec<&str> = filter.split('/').collect();
    let topic_parts: Vec<&str> = topic.split('/').collect();

    for (i, &f) in filter_parts.iter().enumerate() {
        if f == "#" {
            return i + 1 == filter_parts.len();
        }
        let Some(&t) = topic_parts.get(i) else {
            return false;
        };
        if f != "+" && f != t {
            return false;
        }
    }

    filter_parts.len() == topic_parts.len()
}

impl MqttPacket {
    /// Encode this packet into MQTT v3.1.1 wire format.
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        let fixed_header = match self {
            MqttPacket::Connect(c) => {
                write_utf8(&mut body, &c.protocol_name);
                body.push(c.protocol_level);
                let mut flags = 0u8;
                if c.clean_session {
                    flags |= 0x02;
                }
                if let Some(w) = &c.will {
                    flags |= 0x04;
                    flags |= (w.qos & 0x03) << 3;
                    if w.retain {
                        flags |= 0x20;
                    }
                }
                if c.password.is_some() {
                    flags |= 0x40;
                }
                if c.username.is_some() {
                    flags |= 0x80;
                }
                body.push(flags);
                body.extend_from_slice(&c.keep_alive.to_be_bytes());
                write_utf8(&mut body, &c.client_id);
                if let Some(w) = &c.will {
                    write_utf8(&mut body, &w.topic);
                    write_bytes(&mut body, &w.message);
                }
                if let Some(u) = &c.username {
                    write_utf8(&mut body, u);
                }
                if let Some(p) = &c.password {
                    write_bytes(&mut body, p);
                }
                0x10
            }
            MqttPacket::ConnAck {
                session_present,
                return_code,
            } => {
                body.push(if *session_present { 0x01 } else { 0x00 });
                body.push(*return_code);
                0x20
            }
            MqttPacket::Publish {
                dup,
                qos,
                retain,
                topic,
                packet_id,
                payload,
            } => {
                write_utf8(&mut body, topic);
                if *qos > 0 {
                    let pid = packet_id.unwrap_or(1);
                    body.extend_from_slice(&pid.to_be_bytes());
                }
                body.extend_from_slice(payload);
                let mut header = 0x30u8;
                if *dup {
                    header |= 0x08;
                }
                header |= (*qos & 0x03) << 1;
                if *retain {
                    header |= 0x01;
                }
                header
            }
            MqttPacket::PubAck { packet_id } => {
                body.extend_from_slice(&packet_id.to_be_bytes());
                0x40
            }
            MqttPacket::Subscribe { packet_id, topics } => {
                body.extend_from_slice(&packet_id.to_be_bytes());
                for (filter, qos) in topics {
                    write_utf8(&mut body, filter);
                    body.push(*qos & 0x03);
                }
                0x82
            }
            MqttPacket::SubAck {
                packet_id,
                return_codes,
            } => {
                body.extend_from_slice(&packet_id.to_be_bytes());
                body.extend_from_slice(return_codes);
                0x90
            }
            MqttPacket::Unsubscribe { packet_id, topics } => {
                body.extend_from_slice(&packet_id.to_be_bytes());
                for filter in topics {
                    write_utf8(&mut body, filter);
                }
                0xa2
            }
            MqttPacket::UnsubAck { packet_id } => {
                body.extend_from_slice(&packet_id.to_be_bytes());
                0xb0
            }
            MqttPacket::PingReq => 0xc0,
            MqttPacket::PingResp => 0xd0,
            MqttPacket::Disconnect => 0xe0,
        };

        let mut out = Vec::with_capacity(5 + body.len());
        out.push(fixed_header);
        encode_remaining_len(body.len(), &mut out);
        out.extend_from_slice(&body);
        out
    }

    /// Decode a single MQTT v3.1.1 packet from `buf`.
    ///
    /// Returns `Ok(None)` if `buf` does not yet contain a complete packet.
    pub fn decode(buf: &[u8]) -> Result<Option<(Self, usize)>, String> {
        if buf.is_empty() {
            return Ok(None);
        }
        let header = buf[0];
        let packet_type = header >> 4;
        let flags = header & 0x0f;

        let Some((remaining_len, len_bytes)) = decode_remaining_len(&buf[1..])? else {
            return Ok(None);
        };
        let total_len = 1 + len_bytes + remaining_len;
        if buf.len() < total_len {
            return Ok(None);
        }
        let payload = &buf[1 + len_bytes..total_len];
        let mut pos = 0usize;

        let pkt = match packet_type {
            1 => {
                let protocol_name = read_utf8(payload, &mut pos)?;
                let protocol_level = read_u8(payload, &mut pos)?;
                let connect_flags = read_u8(payload, &mut pos)?;
                let keep_alive = read_u16(payload, &mut pos)?;
                let client_id = read_utf8(payload, &mut pos)?;

                let clean_session = (connect_flags & 0x02) != 0;
                let will_flag = (connect_flags & 0x04) != 0;
                let will_qos = (connect_flags >> 3) & 0x03;
                let will_retain = (connect_flags & 0x20) != 0;
                let password_flag = (connect_flags & 0x40) != 0;
                let username_flag = (connect_flags & 0x80) != 0;

                let will = if will_flag {
                    let topic = read_utf8(payload, &mut pos)?;
                    let message = read_len_bytes(payload, &mut pos)?;
                    Some(WillMessage {
                        topic,
                        message,
                        qos: will_qos,
                        retain: will_retain,
                    })
                } else {
                    None
                };

                let username = if username_flag {
                    Some(read_utf8(payload, &mut pos)?)
                } else {
                    None
                };

                let password = if password_flag {
                    Some(read_len_bytes(payload, &mut pos)?)
                } else {
                    None
                };

                MqttPacket::Connect(ConnectPacket {
                    protocol_name,
                    protocol_level,
                    clean_session,
                    keep_alive,
                    client_id,
                    will,
                    username,
                    password,
                })
            }
            2 => {
                let ack_flags = read_u8(payload, &mut pos)?;
                let return_code = read_u8(payload, &mut pos)?;
                MqttPacket::ConnAck {
                    session_present: (ack_flags & 0x01) != 0,
                    return_code,
                }
            }
            3 => {
                let dup = (flags & 0x08) != 0;
                let qos = (flags >> 1) & 0x03;
                let retain = (flags & 0x01) != 0;
                let topic = read_utf8(payload, &mut pos)?;
                let packet_id = if qos > 0 {
                    Some(read_u16(payload, &mut pos)?)
                } else {
                    None
                };
                let data = payload[pos..].to_vec();
                MqttPacket::Publish {
                    dup,
                    qos,
                    retain,
                    topic,
                    packet_id,
                    payload: data,
                }
            }
            4 => MqttPacket::PubAck {
                packet_id: read_u16(payload, &mut pos)?,
            },
            8 => {
                let packet_id = read_u16(payload, &mut pos)?;
                let mut topics = Vec::new();
                while pos < payload.len() {
                    let filter = read_utf8(payload, &mut pos)?;
                    let qos = read_u8(payload, &mut pos)? & 0x03;
                    topics.push((filter, qos));
                }
                MqttPacket::Subscribe { packet_id, topics }
            }
            9 => {
                let packet_id = read_u16(payload, &mut pos)?;
                let return_codes = payload[pos..].to_vec();
                MqttPacket::SubAck {
                    packet_id,
                    return_codes,
                }
            }
            10 => {
                let packet_id = read_u16(payload, &mut pos)?;
                let mut topics = Vec::new();
                while pos < payload.len() {
                    topics.push(read_utf8(payload, &mut pos)?);
                }
                MqttPacket::Unsubscribe { packet_id, topics }
            }
            11 => MqttPacket::UnsubAck {
                packet_id: read_u16(payload, &mut pos)?,
            },
            12 => MqttPacket::PingReq,
            13 => MqttPacket::PingResp,
            14 => MqttPacket::Disconnect,
            other => return Err(format!("unsupported MQTT packet type: {other}")),
        };

        Ok(Some((pkt, total_len)))
    }
}

fn encode_remaining_len(mut len: usize, out: &mut Vec<u8>) {
    loop {
        let mut byte = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
}

fn decode_remaining_len(buf: &[u8]) -> Result<Option<(usize, usize)>, String> {
    let mut multiplier = 1usize;
    let mut value = 0usize;
    for (i, &byte) in buf.iter().enumerate() {
        if i >= 4 {
            return Err("malformed MQTT remaining length".to_string());
        }
        value += ((byte & 0x7f) as usize) * multiplier;
        if (byte & 0x80) == 0 {
            return Ok(Some((value, i + 1)));
        }
        multiplier *= 128;
    }
    Ok(None)
}

fn write_utf8(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn read_u8(buf: &[u8], pos: &mut usize) -> Result<u8, String> {
    if *pos >= buf.len() {
        return Err("unexpected end of MQTT packet".to_string());
    }
    let b = buf[*pos];
    *pos += 1;
    Ok(b)
}

fn read_u16(buf: &[u8], pos: &mut usize) -> Result<u16, String> {
    if buf.len().saturating_sub(*pos) < 2 {
        return Err("unexpected end of MQTT packet".to_string());
    }
    let v = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]);
    *pos += 2;
    Ok(v)
}

fn read_len_bytes(buf: &[u8], pos: &mut usize) -> Result<Vec<u8>, String> {
    let len = read_u16(buf, pos)? as usize;
    if buf.len().saturating_sub(*pos) < len {
        return Err("unexpected end of MQTT packet".to_string());
    }
    let out = buf[*pos..*pos + len].to_vec();
    *pos += len;
    Ok(out)
}

fn read_utf8(buf: &[u8], pos: &mut usize) -> Result<String, String> {
    let bytes = read_len_bytes(buf, pos)?;
    String::from_utf8(bytes).map_err(|e| format!("invalid UTF-8 in MQTT string: {e}"))
}

type AuthFn = Arc<dyn Fn(Option<&str>, Option<&str>) -> bool + Send + Sync>;
type BoxFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
type RouteHandler = Arc<dyn Fn(MqttMessage) -> BoxFuture + Send + Sync>;

struct Subscriber {
    id: u64,
    tx: mpsc::UnboundedSender<MqttPacket>,
    filters: Vec<(String, u8)>,
    next_packet_id: u16,
}

pub(crate) struct BrokerInner {
    auth: RwLock<Option<AuthFn>>,
    routes: RwLock<Vec<(String, RouteHandler)>>,
    retained: RwLock<HashMap<String, MqttMessage>>,
    subscribers: RwLock<Vec<Subscriber>>,
    channels: RwLock<Vec<(String, broadcast::Sender<MqttMessage>)>>,
    next_client_num: AtomicU64,
}

/// In-process & TCP MQTT v3.1.1 broker with topic routing, retained messages, LWT, and SSE/HTTP bridging.
#[derive(Clone)]
pub struct MqttBroker {
    inner: Arc<BrokerInner>,
}

impl Default for MqttBroker {
    fn default() -> Self {
        Self::new()
    }
}

impl MqttBroker {
    /// Create a new [`MqttBroker`] instance.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(BrokerInner {
                auth: RwLock::new(None),
                routes: RwLock::new(Vec::new()),
                retained: RwLock::new(HashMap::new()),
                subscribers: RwLock::new(Vec::new()),
                channels: RwLock::new(Vec::new()),
                next_client_num: AtomicU64::new(1),
            }),
        }
    }

    /// Configure an optional authentication callback receiving `(username, password)`.
    ///
    /// Returning `false` rejects the `CONNECT` with `CONNACK` return code `5` (Not Authorized).
    pub fn set_auth<F>(&self, auth_fn: F)
    where
        F: Fn(Option<&str>, Option<&str>) -> bool + Send + Sync + 'static,
    {
        *self.inner.auth.write().unwrap() = Some(Arc::new(auth_fn));
    }

    /// Register a server-side async handler for messages matching `topic_filter`.
    pub fn handle<F, Fut>(&self, topic_filter: &str, callback: F)
    where
        F: Fn(MqttMessage) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let handler: RouteHandler = Arc::new(move |msg| Box::pin(callback(msg)));
        self.inner
            .routes
            .write()
            .unwrap()
            .push((topic_filter.to_string(), handler));
    }

    /// Create a `tokio::sync::broadcast::Receiver<MqttMessage>` for bridging MQTT topics to SSE/HTTP.
    pub fn subscribe_channel(&self, topic_filter: &str) -> broadcast::Receiver<MqttMessage> {
        let (tx, rx) = broadcast::channel(256);
        self.inner
            .channels
            .write()
            .unwrap()
            .push((topic_filter.to_string(), tx));
        rx
    }

    /// Publish a message from in-process Rust code to all matching TCP subscribers,
    /// broadcast channels, and `handle()` callbacks.
    pub async fn publish(&self, topic: &str, payload: impl Into<Vec<u8>>, retain: bool) {
        let msg = MqttMessage {
            topic: topic.to_string(),
            payload: payload.into(),
            qos: 0,
            retain,
        };
        dispatch_message(&self.inner, msg).await;
    }

    /// Serve MQTT connections on an already-bound `TcpListener`.
    pub async fn serve(&self, listener: TcpListener) -> std::io::Result<()> {
        loop {
            let (stream, _) = listener.accept().await?;
            let inner = self.inner.clone();
            tokio::spawn(async move {
                let _ = handle_client(inner, stream).await;
            });
        }
    }

    /// Bind to `addr` (e.g., `"0.0.0.0:1883"`) and serve MQTT connections.
    pub async fn listen(&self, addr: &str) -> std::io::Result<()> {
        let listener = TcpListener::bind(addr).await?;
        self.serve(listener).await
    }

    pub(crate) fn inner(&self) -> Arc<BrokerInner> {
        self.inner.clone()
    }
}

async fn dispatch_message(inner: &Arc<BrokerInner>, msg: MqttMessage) {
    if msg.retain {
        let mut retained = inner.retained.write().unwrap();
        if msg.payload.is_empty() {
            retained.remove(&msg.topic);
        } else {
            retained.insert(msg.topic.clone(), msg.clone());
        }
    }

    // Deliver to TCP subscribers
    {
        let mut subs = inner.subscribers.write().unwrap();
        for sub in subs.iter_mut() {
            if let Some((_, granted_qos)) = sub
                .filters
                .iter()
                .filter(|(f, _)| match_topic(f, &msg.topic))
                .max_by_key(|(_, q)| *q)
            {
                let deliver_qos = (*granted_qos).min(msg.qos);
                let packet_id = if deliver_qos > 0 {
                    let pid = sub.next_packet_id;
                    sub.next_packet_id = sub.next_packet_id.wrapping_add(1).max(1);
                    Some(pid)
                } else {
                    None
                };
                let _ = sub.tx.send(MqttPacket::Publish {
                    dup: false,
                    qos: deliver_qos,
                    retain: false,
                    topic: msg.topic.clone(),
                    packet_id,
                    payload: msg.payload.clone(),
                });
            }
        }
    }

    // Deliver to broadcast channels (SSE/HTTP bridges)
    {
        let mut channels = inner.channels.write().unwrap();
        channels.retain(|(filter, tx)| {
            if match_topic(filter, &msg.topic) {
                let _ = tx.send(msg.clone());
            }
            tx.receiver_count() > 0
        });
    }

    // Collect matching server-side route handlers
    let handlers: Vec<RouteHandler> = {
        let routes = inner.routes.read().unwrap();
        routes
            .iter()
            .filter(|(filter, _)| match_topic(filter, &msg.topic))
            .map(|(_, h)| h.clone())
            .collect()
    };

    for handler in handlers {
        handler(msg.clone()).await;
    }
}

pub(crate) async fn handle_client<S>(inner: Arc<BrokerInner>, mut stream: S) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut read_buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    // Wait for initial CONNECT packet
    let connect = loop {
        if let Some((pkt, consumed)) = MqttPacket::decode(&read_buf)? {
            read_buf.drain(..consumed);
            match pkt {
                MqttPacket::Connect(c) => break c,
                _ => return Err("first MQTT packet must be CONNECT".to_string()),
            }
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("read error: {e}"))?;
        if n == 0 {
            return Err("EOF before CONNECT".to_string());
        }
        read_buf.extend_from_slice(&tmp[..n]);
    };

    // Check authentication if configured
    let authorized = {
        let auth_guard = inner.auth.read().unwrap();
        if let Some(auth_fn) = auth_guard.as_ref() {
            let pass_str = connect
                .password
                .as_deref()
                .and_then(|b| std::str::from_utf8(b).ok());
            auth_fn(connect.username.as_deref(), pass_str)
        } else {
            true
        }
    };

    if !authorized {
        let connack = MqttPacket::ConnAck {
            session_present: false,
            return_code: 5,
        };
        let _ = stream.write_all(&connack.encode()).await;
        let _ = stream.shutdown().await;
        return Ok(());
    }

    let connack = MqttPacket::ConnAck {
        session_present: false,
        return_code: 0,
    };
    stream
        .write_all(&connack.encode())
        .await
        .map_err(|e| format!("write error: {e}"))?;

    let client_num = inner.next_client_num.fetch_add(1, Ordering::Relaxed);
    let (tx, mut rx) = mpsc::unbounded_channel::<MqttPacket>();
    {
        inner.subscribers.write().unwrap().push(Subscriber {
            id: client_num,
            tx: tx.clone(),
            filters: Vec::new(),
            next_packet_id: 1,
        });
    }

    let mut lwt = connect.will;
    let mut graceful_disconnect = false;

    loop {
        // Process any already-buffered packets first
        while let Some((pkt, consumed)) = MqttPacket::decode(&read_buf)? {
            read_buf.drain(..consumed);
            match pkt {
                MqttPacket::PingReq => {
                    let _ = tx.send(MqttPacket::PingResp);
                }
                MqttPacket::Subscribe { packet_id, topics } => {
                    let mut return_codes = Vec::with_capacity(topics.len());
                    let mut retained_to_send = Vec::new();
                    {
                        let mut subs = inner.subscribers.write().unwrap();
                        if let Some(sub) = subs.iter_mut().find(|s| s.id == client_num) {
                            for (filter, req_qos) in &topics {
                                let granted = (*req_qos).min(1);
                                return_codes.push(granted);
                                if let Some(existing) =
                                    sub.filters.iter_mut().find(|(f, _)| f == filter)
                                {
                                    existing.1 = granted;
                                } else {
                                    sub.filters.push((filter.clone(), granted));
                                }
                            }
                        }
                    }
                    let _ = tx.send(MqttPacket::SubAck {
                        packet_id,
                        return_codes,
                    });

                    // Deliver matching retained messages
                    {
                        let retained = inner.retained.read().unwrap();
                        for (filter, req_qos) in &topics {
                            let granted = (*req_qos).min(1);
                            for msg in retained.values() {
                                if match_topic(filter, &msg.topic) {
                                    let mut m = msg.clone();
                                    m.qos = granted.min(m.qos);
                                    retained_to_send.push(m);
                                }
                            }
                        }
                    }
                    for m in retained_to_send {
                        let pid = if m.qos > 0 { Some(1) } else { None };
                        let _ = tx.send(MqttPacket::Publish {
                            dup: false,
                            qos: m.qos,
                            retain: true,
                            topic: m.topic,
                            packet_id: pid,
                            payload: m.payload,
                        });
                    }
                }
                MqttPacket::Unsubscribe { packet_id, topics } => {
                    {
                        let mut subs = inner.subscribers.write().unwrap();
                        if let Some(sub) = subs.iter_mut().find(|s| s.id == client_num) {
                            sub.filters.retain(|(f, _)| !topics.contains(f));
                        }
                    }
                    let _ = tx.send(MqttPacket::UnsubAck { packet_id });
                }
                MqttPacket::Publish {
                    qos,
                    retain,
                    topic,
                    packet_id,
                    payload,
                    ..
                } => {
                    if qos == 1 {
                        if let Some(pid) = packet_id {
                            let _ = tx.send(MqttPacket::PubAck { packet_id: pid });
                        }
                    }
                    let msg = MqttMessage {
                        topic,
                        payload,
                        qos,
                        retain,
                    };
                    dispatch_message(&inner, msg).await;
                }
                MqttPacket::PubAck { .. } => {}
                MqttPacket::Disconnect => {
                    lwt = None;
                    graceful_disconnect = true;
                    break;
                }
                _ => {}
            }
        }

        if graceful_disconnect {
            // Flush any pending outbound packets before closing
            while let Ok(out_pkt) = rx.try_recv() {
                let _ = stream.write_all(&out_pkt.encode()).await;
            }
            break;
        }

        tokio::select! {
            read_res = stream.read(&mut tmp) => {
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => read_buf.extend_from_slice(&tmp[..n]),
                }
            }
            Some(out_pkt) = rx.recv() => {
                if stream.write_all(&out_pkt.encode()).await.is_err() {
                    break;
                }
            }
        }
    }

    // Remove subscriber
    {
        let mut subs = inner.subscribers.write().unwrap();
        subs.retain(|s| s.id != client_num);
    }

    // Publish LWT if client disconnected abruptly
    if let Some(will) = lwt {
        let msg = MqttMessage {
            topic: will.topic,
            payload: will.message,
            qos: will.qos,
            retain: will.retain,
        };
        dispatch_message(&inner, msg).await;
    }

    Ok(())
}
