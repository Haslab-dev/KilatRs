use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use kilatrs::iot::{
    compute_accept_key, decode_frame, encode_frame, AllowedCNs, CborRpcClient, CborRpcError,
    CborRpcServer, CborValue, ClientCertInfo, MqttBroker, MqttPacket, MtlsAuth, WsOpcode,
};
use kilatrs::routing::{get, post};
use kilatrs::{
    hmac_sha256, matches_cron, sha256, sign_webhook, verify_webhook, webhook_verifier,
    CronScheduler, Ctx, JobQueue, Kilat, McpServer, MemoryStore, Store, WebhookError,
};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

async fn body_text(res: kilatrs::KilatResponse) -> String {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

async fn body_json(res: kilatrs::KilatResponse) -> Value {
    let text = body_text(res).await;
    serde_json::from_str(&text).unwrap()
}

#[tokio::test]
async fn test_store_ttl_and_incr() {
    let store = MemoryStore::new();

    // Basic set/get/delete
    store
        .set("greeting", b"hello".to_vec(), None)
        .await
        .unwrap();
    assert_eq!(
        store.get("greeting").await.unwrap(),
        Some(b"hello".to_vec())
    );
    store.delete("greeting").await.unwrap();
    assert_eq!(store.get("greeting").await.unwrap(), None);

    // TTL expiration
    store
        .set("ephemeral", b"temp".to_vec(), Some(Duration::from_millis(40)))
        .await
        .unwrap();
    assert_eq!(
        store.get("ephemeral").await.unwrap(),
        Some(b"temp".to_vec())
    );
    tokio::time::sleep(Duration::from_millis(65)).await;
    assert_eq!(store.get("ephemeral").await.unwrap(), None);

    // Atomic incr + TTL reset
    assert_eq!(
        store
            .incr("counter", 1, Some(Duration::from_millis(50)))
            .await
            .unwrap(),
        1
    );
    assert_eq!(store.incr("counter", 5, None).await.unwrap(), 6);
    assert_eq!(store.incr("counter", -2, None).await.unwrap(), 4);

    tokio::time::sleep(Duration::from_millis(70)).await;
    assert_eq!(store.incr("counter", 10, None).await.unwrap(), 10);
}

#[tokio::test]
async fn test_job_queue_retry_dlq_and_cron() {
    let queue = JobQueue::new(2).with_base_backoff(Duration::from_millis(10));
    let flaky_attempts = Arc::new(AtomicU32::new(0));
    let flaky_clone = Arc::clone(&flaky_attempts);

    queue.register("flaky", move |_payload| {
        let count = flaky_clone.fetch_add(1, Ordering::SeqCst) + 1;
        async move {
            if count < 3 {
                Err(format!("transient failure #{count}"))
            } else {
                Ok(())
            }
        }
    });

    queue.register("always_fail", |_payload| async move {
        Err("fatal error".to_string())
    });

    queue.start();
    queue.enqueue("flaky", b"ok-payload".to_vec(), 2);
    queue.enqueue("always_fail", b"bad-payload".to_vec(), 1);

    // Wait for retries to settle
    tokio::time::sleep(Duration::from_millis(150)).await;

    assert_eq!(flaky_attempts.load(Ordering::SeqCst), 3);
    let dlq = queue.dlq();
    assert_eq!(dlq.len(), 1);
    assert_eq!(dlq[0].name, "always_fail");
    assert_eq!(dlq[0].payload, b"bad-payload");
    assert_eq!(dlq[0].attempts, 2);
    assert_eq!(dlq[0].last_error, "fatal error");

    queue.shutdown().await;

    // CronScheduler interval + 5-field cron matcher
    let ticks = Arc::new(AtomicU32::new(0));
    let ticks_clone = Arc::clone(&ticks);
    let cron = CronScheduler::new();
    cron.every(Duration::from_millis(20), "heartbeat", move || {
        let t = Arc::clone(&ticks_clone);
        async move {
            t.fetch_add(1, Ordering::SeqCst);
        }
    });
    cron.schedule("*/5 0-23 * * 0,7", "five_min_check", || async {})
        .unwrap();
    assert!(cron.schedule("invalid", "bad", || async {}).is_err());

    cron.start();
    tokio::time::sleep(Duration::from_millis(75)).await;
    cron.shutdown().await;
    assert!(ticks.load(Ordering::SeqCst) >= 2);

    // 1970-01-01T00:05:00Z is Thursday (dow=4), minute=5, hour=0, dom=1, month=1
    assert!(matches_cron("5 0 1 1 4", 300).unwrap());
    assert!(!matches_cron("6 0 1 1 4", 300).unwrap());
    assert!(matches_cron("*/5 * * * *", 300).unwrap());
}

#[tokio::test]
async fn test_webhook_hmac_sha256_anti_replay_and_middleware() {
    // NIST FIPS 180-4 SHA-256("abc")
    let digest = sha256(b"abc");
    let expected_hex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let actual_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(actual_hex, expected_hex);

    // RFC 4231 Test Case 2 for HMAC-SHA256
    let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    let mac_hex: String = mac.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        mac_hex,
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );

    let secret = "whsec_kilat_super_secret";
    let payload = br#"{"event":"invoice.paid","amount":4200}"#;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let sig = sign_webhook(secret, now, payload);
    assert_eq!(verify_webhook(secret, &sig, payload, 300), Ok(()));
    assert_eq!(
        verify_webhook(secret, &sig, b"tampered", 300),
        Err(WebhookError::InvalidSignature)
    );

    let old_sig = sign_webhook(secret, now.saturating_sub(600), payload);
    assert_eq!(
        verify_webhook(secret, &old_sig, payload, 300),
        Err(WebhookError::TimestampExpired)
    );

    // Middleware integration + body restoration
    let app = Arc::new(
        Kilat::new()
            .route(
                "/webhooks/stripe",
                post(|mut ctx: Ctx| async move {
                    let body: Value = ctx.json_body().await.unwrap();
                    (StatusCode::OK, kilatrs::Json(json!({ "received": body["event"] })))
                }),
            )
            .route_layer(webhook_verifier(secret, 300)),
    );

    // Missing header -> 401
    let res = app
        .oneshot(
            Method::POST,
            "/webhooks/stripe",
            HeaderMap::new(),
            Some(Bytes::from_static(payload)),
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // Valid signature -> 200 and body restored
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-kilat-signature",
        HeaderValue::from_str(&sig).unwrap(),
    );
    let res = app
        .oneshot(
            Method::POST,
            "/webhooks/stripe",
            headers,
            Some(Bytes::from_static(payload)),
        )
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let json = body_json(res).await;
    assert_eq!(json["received"], "invoice.paid");
}

#[tokio::test]
async fn test_mcp_server_jsonrpc_and_sse() {
    let mcp = McpServer::new("kilat-mcp", "0.4.0");
    mcp.tool(
        "add",
        "Add two integers",
        json!({
            "type": "object",
            "properties": {
                "a": { "type": "integer" },
                "b": { "type": "integer" }
            },
            "required": ["a", "b"]
        }),
        |args| async move {
            let a = args["a"].as_i64().unwrap_or(0);
            let b = args["b"].as_i64().unwrap_or(0);
            Ok(json!(format!("{}", a + b)))
        },
    )
    .resource(
        "config://app",
        "App Config",
        "application/json",
        |_uri| async move { Ok(r#"{"env":"production"}"#.to_string()) },
    )
    .prompt("greet", "Greeting prompt", |args| async move {
        let user = args["name"].as_str().unwrap_or("world");
        Ok(json!(format!("Hello, {user}!")))
    });

    let app = Arc::new(Kilat::new().nest("/mcp", mcp.router()));

    let post_rpc = |body: Value| {
        let app = Arc::clone(&app);
        async move {
            let mut h = HeaderMap::new();
            h.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            let bytes = Bytes::from(serde_json::to_vec(&body).unwrap());
            app.oneshot(Method::POST, "/mcp", h, Some(bytes)).await
        }
    };

    // initialize
    let res = post_rpc(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" })).await;
    assert_eq!(res.status(), StatusCode::OK);
    let init_json = body_json(res).await;
    assert_eq!(init_json["result"]["serverInfo"]["name"], "kilat-mcp");
    assert_eq!(init_json["result"]["protocolVersion"], "2024-11-05");

    // notifications/initialized
    let res = post_rpc(json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })).await;
    assert_eq!(res.status(), StatusCode::ACCEPTED);

    // tools/list
    let res = post_rpc(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" })).await;
    let tools_json = body_json(res).await;
    assert_eq!(tools_json["result"]["tools"][0]["name"], "add");

    // tools/call
    let res = post_rpc(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "add", "arguments": { "a": 7, "b": 5 } }
    }))
    .await;
    let call_json = body_json(res).await;
    assert_eq!(call_json["result"]["content"][0]["text"], "12");

    // resources/read
    let res = post_rpc(json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "resources/read",
        "params": { "uri": "config://app" }
    }))
    .await;
    let res_json = body_json(res).await;
    assert_eq!(
        res_json["result"]["contents"][0]["text"],
        r#"{"env":"production"}"#
    );

    // prompts/list
    let res = post_rpc(json!({ "jsonrpc": "2.0", "id": 5, "method": "prompts/list" })).await;
    let prompts_json = body_json(res).await;
    assert_eq!(prompts_json["result"]["prompts"][0]["name"], "greet");

    // GET /mcp SSE
    let sse_res = app
        .oneshot(Method::GET, "/mcp", HeaderMap::new(), None)
        .await;
    assert_eq!(sse_res.status(), StatusCode::OK);
    let sse_body = body_text(sse_res).await;
    assert!(sse_body.contains("event: endpoint"));
}

#[tokio::test]
async fn test_mqtt_over_websocket_handshake_and_pubsub() {
    // RFC 6455 §1.3 test vector
    assert_eq!(
        compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );

    // Frame codec masked roundtrip
    let encoded = encode_frame(WsOpcode::Binary, b"mqtt-bytes", Some([1, 2, 3, 4]));
    let (frame, consumed) = decode_frame(&encoded).unwrap().unwrap();
    assert_eq!(consumed, encoded.len());
    assert_eq!(frame.opcode, WsOpcode::Binary);
    assert_eq!(frame.payload, b"mqtt-bytes");

    let broker = MqttBroker::new();
    let mut rx = broker.subscribe_channel("sensors/#");

    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let (tx_shutdown, rx_shutdown) = oneshot::channel::<()>();
    let app = Kilat::new().nest("/mqtt", broker.ws_router());
    let addr_str = addr.to_string();
    let server_handle = tokio::spawn(async move {
        let _ = app
            .listen_with_graceful_shutdown(&addr_str, async {
                let _ = rx_shutdown.await;
            })
            .await;
    });

    tokio::time::sleep(Duration::from_millis(30)).await;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET /mqtt HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: mqtt\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut resp_buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let split_pos = loop {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        resp_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let headers_str = std::str::from_utf8(&resp_buf[..split_pos]).unwrap();
    assert!(headers_str.contains("101 Switching Protocols"));
    assert!(headers_str.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

    let mut ws_buf = resp_buf[split_pos + 4..].to_vec();
    let mask = [0x11, 0x22, 0x33, 0x44];

    // Send MQTT CONNECT over WebSocket binary frame
    let connect_pkt = MqttPacket::Connect(kilatrs::iot::mqtt::ConnectPacket {
        protocol_name: "MQTT".to_string(),
        protocol_level: 4,
        clean_session: true,
        keep_alive: 30,
        client_id: "ws-client-1".to_string(),
        will: None,
        username: None,
        password: None,
    });
    stream
        .write_all(&encode_frame(WsOpcode::Binary, &connect_pkt.encode(), Some(mask)))
        .await
        .unwrap();

    // Read CONNACK
    let connack_frame = loop {
        if let Some((f, c)) = decode_frame(&ws_buf).unwrap() {
            ws_buf.drain(..c);
            break f;
        }
        let n = stream.read(&mut tmp).await.unwrap();
        ws_buf.extend_from_slice(&tmp[..n]);
    };
    let (pkt, _) = MqttPacket::decode(&connack_frame.payload).unwrap().unwrap();
    assert_eq!(
        pkt,
        MqttPacket::ConnAck {
            session_present: false,
            return_code: 0
        }
    );

    // Send SUBSCRIBE to sensors/+
    let sub_pkt = MqttPacket::Subscribe {
        packet_id: 1,
        topics: vec![("sensors/+".to_string(), 0)],
    };
    stream
        .write_all(&encode_frame(WsOpcode::Binary, &sub_pkt.encode(), Some(mask)))
        .await
        .unwrap();

    let suback_frame = loop {
        if let Some((f, c)) = decode_frame(&ws_buf).unwrap() {
            ws_buf.drain(..c);
            break f;
        }
        let n = stream.read(&mut tmp).await.unwrap();
        ws_buf.extend_from_slice(&tmp[..n]);
    };
    let (pkt, _) = MqttPacket::decode(&suback_frame.payload).unwrap().unwrap();
    assert_eq!(
        pkt,
        MqttPacket::SubAck {
            packet_id: 1,
            return_codes: vec![0]
        }
    );

    // Send PUBLISH to sensors/temp
    let pub_pkt = MqttPacket::Publish {
        dup: false,
        qos: 0,
        retain: false,
        topic: "sensors/temp".to_string(),
        packet_id: None,
        payload: b"26.5C".to_vec(),
    };
    stream
        .write_all(&encode_frame(WsOpcode::Binary, &pub_pkt.encode(), Some(mask)))
        .await
        .unwrap();

    // Verify echoed back over WebSocket AND delivered to broker broadcast channel
    let pub_frame = loop {
        if let Some((f, c)) = decode_frame(&ws_buf).unwrap() {
            ws_buf.drain(..c);
            break f;
        }
        let n = stream.read(&mut tmp).await.unwrap();
        ws_buf.extend_from_slice(&tmp[..n]);
    };
    let (pkt, _) = MqttPacket::decode(&pub_frame.payload).unwrap().unwrap();
    match pkt {
        MqttPacket::Publish { topic, payload, .. } => {
            assert_eq!(topic, "sensors/temp");
            assert_eq!(payload, b"26.5C");
        }
        other => panic!("expected PUBLISH, got {other:?}"),
    }

    let bridged = tokio::time::timeout(Duration::from_secs(1), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bridged.topic, "sensors/temp");
    assert_eq!(bridged.payload, b"26.5C");

    let _ = tx_shutdown.send(());
    let _ = server_handle.await;
}

#[tokio::test]
async fn test_mtls_middleware_and_extractor() {
    let mtls = MtlsAuth::new().allow_cn("edge-gw-01");
    let app = Arc::new(
        Kilat::new()
            .route(
                "/telemetry",
                get(|ctx: Ctx| async move {
                    let cert = ctx.extract::<ClientCertInfo>().unwrap();
                    (
                        StatusCode::OK,
                        kilatrs::Json(json!({
                            "verified": cert.verified,
                            "cn": cert.common_name,
                            "dn": cert.subject_dn
                        })),
                    )
                }),
            )
            .route_layer(mtls.middleware()),
    );

    // 1. Missing headers -> 401
    let res = app
        .oneshot(Method::GET, "/telemetry", HeaderMap::new(), None)
        .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // 2. Verified but unauthorized CN -> 403
    let mut headers = HeaderMap::new();
    headers.insert("x-ssl-client-verify", HeaderValue::from_static("SUCCESS"));
    headers.insert(
        "x-ssl-client-s-dn",
        HeaderValue::from_static("CN=rogue-device,O=Other"),
    );
    let res = app
        .oneshot(Method::GET, "/telemetry", headers, None)
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // 3. Verified + allowed CN -> 200
    let mut headers = HeaderMap::new();
    headers.insert("x-ssl-client-verify", HeaderValue::from_static("SUCCESS"));
    headers.insert(
        "x-ssl-client-s-dn",
        HeaderValue::from_static("/O=KilatIoT/CN=edge-gw-01"),
    );
    let res = app
        .oneshot(Method::GET, "/telemetry", headers, None)
        .await;
    assert_eq!(res.status(), StatusCode::OK);
    let body = body_json(res).await;
    assert_eq!(body["verified"], true);
    assert_eq!(body["cn"], "edge-gw-01");

    // Ensure AllowedCNs helper works
    let allowlist = AllowedCNs::new(["gw-1", "gw-2"]);
    assert!(allowlist.contains("gw-1"));
    assert!(!allowlist.contains("gw-3"));
}

#[tokio::test]
async fn test_cbor_rpc_roundtrip() {
    let rpc = CborRpcServer::new();
    rpc.register("mul", |params| async move {
        if let CborValue::Array(items) = params {
            if let (Some(CborValue::Unsigned(a)), Some(CborValue::Unsigned(b))) =
                (items.first(), items.get(1))
            {
                return Ok(CborValue::Unsigned(a * b));
            }
        }
        Err(CborRpcError::invalid_params("expected [u64, u64]"))
    });

    let app = Arc::new(Kilat::new().nest("/rpc", rpc.router()));

    // In-memory oneshot call
    let res = CborRpcClient::call_oneshot(
        &app,
        "/rpc",
        "mul",
        CborValue::Array(vec![CborValue::Unsigned(6), CborValue::Unsigned(7)]),
    )
    .await
    .unwrap();
    assert_eq!(res, CborValue::Unsigned(42));

    // Unknown method -> -32601
    let err = CborRpcClient::call_oneshot(&app, "/rpc", "missing", CborValue::Null)
        .await
        .unwrap_err();
    assert_eq!(err.code, -32601);

    // Real TCP roundtrip via CborRpcClient
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let (tx_shutdown, rx_shutdown) = oneshot::channel::<()>();
    let addr_str = addr.to_string();
    let server_app = Arc::try_unwrap(app).ok().unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = server_app
            .listen_with_graceful_shutdown(&addr_str, async {
                let _ = rx_shutdown.await;
            })
            .await;
    });

    tokio::time::sleep(Duration::from_millis(30)).await;

    let client = CborRpcClient::new(addr.to_string(), "/rpc");
    let tcp_res = client
        .call(
            "mul",
            CborValue::Array(vec![CborValue::Unsigned(9), CborValue::Unsigned(9)]),
        )
        .await
        .unwrap();
    assert_eq!(tcp_res, CborValue::Unsigned(81));

    let _ = tx_shutdown.send(());
    let _ = server_handle.await;
}
