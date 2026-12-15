use std::sync::Arc;
use std::time::Duration;

use kilatrs::iot::cbor::{decode as cbor_decode, encode as cbor_encode, CborValue};
use kilatrs::iot::coap::{CoapCode, CoapOption, CoapPacket, CoapResponse, CoapRouter, CoapType, OPT_URI_PATH};
use kilatrs::iot::gateway::{ota_manifest, ShadowStore};
use kilatrs::iot::mqtt::{match_topic, ConnectPacket, MqttBroker, MqttPacket, WillMessage};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;

async fn read_mqtt_packet(stream: &mut TcpStream, buf: &mut Vec<u8>) -> MqttPacket {
    let mut tmp = [0u8; 4096];
    loop {
        if let Some((pkt, consumed)) = MqttPacket::decode(buf).expect("valid mqtt packet") {
            buf.drain(..consumed);
            return pkt;
        }
        let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut tmp))
            .await
            .expect("mqtt read timeout")
            .expect("mqtt read io");
        assert!(n > 0, "unexpected EOF while reading MQTT packet");
        buf.extend_from_slice(&tmp[..n]);
    }
}

#[test]
fn test_cbor_roundtrip_and_json_conversion() {
    let original = CborValue::Map(vec![
        ("u".to_string(), CborValue::Unsigned(42)),
        ("big_u".to_string(), CborValue::Unsigned(1_000_000_000_000)),
        ("neg".to_string(), CborValue::Negative(-12345)),
        ("bytes".to_string(), CborValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef])),
        ("text".to_string(), CborValue::Text("kilatrs-iot".to_string())),
        ("bool_t".to_string(), CborValue::Bool(true)),
        ("bool_f".to_string(), CborValue::Bool(false)),
        ("null".to_string(), CborValue::Null),
        ("float".to_string(), CborValue::Float(23.75)),
        (
            "arr".to_string(),
            CborValue::Array(vec![
                CborValue::Unsigned(1),
                CborValue::Negative(-2),
                CborValue::Text("three".to_string()),
            ]),
        ),
    ]);

    let encoded = cbor_encode(&original);
    let decoded = cbor_decode(&encoded).expect("cbor decode");
    assert_eq!(decoded, original);

    let json_val = json!({
        "device": "sensor-01",
        "temp": 24.5,
        "count": 100,
        "offset": -5,
        "active": true,
        "meta": null,
        "tags": ["edge", "mqtt"]
    });
    let cbor_from_json = CborValue::from_json(&json_val);
    let bytes = cbor_encode(&cbor_from_json);
    let decoded_from_json = cbor_decode(&bytes).expect("cbor decode json");
    assert_eq!(decoded_from_json.to_json(), json_val);
}

#[test]
fn test_mqtt_wildcard_matching() {
    // Exact matches
    assert!(match_topic("sensors/room1/temp", "sensors/room1/temp"));
    assert!(!match_topic("sensors/room1/temp", "sensors/room2/temp"));

    // Single-level '+' wildcard
    assert!(match_topic("sensors/+/temp", "sensors/room1/temp"));
    assert!(match_topic("sensors/+/temp", "sensors/room2/temp"));
    assert!(!match_topic("sensors/+/temp", "sensors/room1/humidity"));
    assert!(!match_topic("sensors/+/temp", "sensors/room1/floor2/temp"));
    assert!(match_topic("sensors/+", "sensors/"));

    // Multi-level '#' wildcard
    assert!(match_topic("sensors/#", "sensors"));
    assert!(match_topic("sensors/#", "sensors/room1"));
    assert!(match_topic("sensors/#", "sensors/room1/temp/celsius"));
    assert!(match_topic("#", "any/topic/here"));

    // $SYS rules: '+' and '#' at start MUST NOT match '$' topics
    assert!(!match_topic("#", "$SYS/broker/clients/connected"));
    assert!(!match_topic("+/broker/clients", "$SYS/broker/clients"));
    assert!(match_topic("$SYS/#", "$SYS/broker/clients/connected"));
    assert!(match_topic("$SYS/+/clients", "$SYS/broker/clients"));
}

#[tokio::test]
async fn test_mqtt_broker_tcp_end_to_end() {
    let broker = Arc::new(MqttBroker::new());

    // Register auth: allow ("device1", "secret"), reject others
    broker.set_auth(|user, pass| matches!((user, pass), (Some("device1"), Some("secret"))));

    // Register server-side handle() callback
    let handled_msgs = Arc::new(Mutex::new(Vec::<(String, Vec<u8>)>::new()));
    let handled_clone = handled_msgs.clone();
    broker.handle("telemetry/+", move |msg| {
        let store = handled_clone.clone();
        async move {
            store.lock().await.push((msg.topic, msg.payload));
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let broker_srv = broker.clone();
    tokio::spawn(async move {
        let _ = broker_srv.serve(listener).await;
    });

    // 1. Auth rejection test (CONNACK code 5)
    {
        let mut bad_client = TcpStream::connect(addr).await.unwrap();
        let mut buf = Vec::new();
        let conn = MqttPacket::Connect(ConnectPacket {
            protocol_name: "MQTT".to_string(),
            protocol_level: 4,
            clean_session: true,
            keep_alive: 30,
            client_id: "bad-client".to_string(),
            will: None,
            username: Some("device1".to_string()),
            password: Some(b"wrong".to_vec()),
        });
        bad_client.write_all(&conn.encode()).await.unwrap();
        let ack = read_mqtt_packet(&mut bad_client, &mut buf).await;
        assert_eq!(
            ack,
            MqttPacket::ConnAck {
                session_present: false,
                return_code: 5
            }
        );
    }

    // 2. Connect Subscriber A
    let mut sub_a = TcpStream::connect(addr).await.unwrap();
    let mut buf_a = Vec::new();
    sub_a
        .write_all(
            &MqttPacket::Connect(ConnectPacket {
                protocol_name: "MQTT".to_string(),
                protocol_level: 4,
                clean_session: true,
                keep_alive: 30,
                client_id: "sub-a".to_string(),
                will: None,
                username: Some("device1".to_string()),
                password: Some(b"secret".to_vec()),
            })
            .encode(),
        )
        .await
        .unwrap();
    assert_eq!(
        read_mqtt_packet(&mut sub_a, &mut buf_a).await,
        MqttPacket::ConnAck {
            session_present: false,
            return_code: 0
        }
    );

    // Subscribe to telemetry/# and status/+
    sub_a
        .write_all(
            &MqttPacket::Subscribe {
                packet_id: 1,
                topics: vec![
                    ("telemetry/#".to_string(), 1),
                    ("status/+".to_string(), 0),
                ],
            }
            .encode(),
        )
        .await
        .unwrap();
    assert_eq!(
        read_mqtt_packet(&mut sub_a, &mut buf_a).await,
        MqttPacket::SubAck {
            packet_id: 1,
            return_codes: vec![1, 0]
        }
    );

    // 3. Connect Publisher B with LWT
    let mut pub_b = TcpStream::connect(addr).await.unwrap();
    let mut buf_b = Vec::new();
    pub_b
        .write_all(
            &MqttPacket::Connect(ConnectPacket {
                protocol_name: "MQTT".to_string(),
                protocol_level: 4,
                clean_session: true,
                keep_alive: 30,
                client_id: "pub-b".to_string(),
                will: Some(WillMessage {
                    topic: "status/pub-b".to_string(),
                    message: b"offline".to_vec(),
                    qos: 0,
                    retain: false,
                }),
                username: Some("device1".to_string()),
                password: Some(b"secret".to_vec()),
            })
            .encode(),
        )
        .await
        .unwrap();
    assert_eq!(
        read_mqtt_packet(&mut pub_b, &mut buf_b).await,
        MqttPacket::ConnAck {
            session_present: false,
            return_code: 0
        }
    );

    // Publish QoS 0
    pub_b
        .write_all(
            &MqttPacket::Publish {
                dup: false,
                qos: 0,
                retain: false,
                topic: "telemetry/temp".to_string(),
                packet_id: None,
                payload: b"22.5".to_vec(),
            }
            .encode(),
        )
        .await
        .unwrap();

    match read_mqtt_packet(&mut sub_a, &mut buf_a).await {
        MqttPacket::Publish {
            topic,
            payload,
            qos,
            ..
        } => {
            assert_eq!(topic, "telemetry/temp");
            assert_eq!(payload, b"22.5");
            assert_eq!(qos, 0);
        }
        other => panic!("expected Publish, got {other:?}"),
    }

    // Publish QoS 1 + RETAIN
    pub_b
        .write_all(
            &MqttPacket::Publish {
                dup: false,
                qos: 1,
                retain: true,
                topic: "telemetry/humidity".to_string(),
                packet_id: Some(77),
                payload: b"60%".to_vec(),
            }
            .encode(),
        )
        .await
        .unwrap();

    // Publisher B receives PUBACK for packet_id 77
    assert_eq!(
        read_mqtt_packet(&mut pub_b, &mut buf_b).await,
        MqttPacket::PubAck { packet_id: 77 }
    );

    // Subscriber A receives QoS 1 Publish
    match read_mqtt_packet(&mut sub_a, &mut buf_a).await {
        MqttPacket::Publish {
            topic,
            payload,
            qos,
            packet_id,
            ..
        } => {
            assert_eq!(topic, "telemetry/humidity");
            assert_eq!(payload, b"60%");
            assert_eq!(qos, 1);
            assert!(packet_id.is_some());
        }
        other => panic!("expected QoS 1 Publish, got {other:?}"),
    }

    // Verify handle() callback received both telemetry messages
    tokio::time::sleep(Duration::from_millis(20)).await;
    {
        let recorded = handled_msgs.lock().await;
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0], ("telemetry/temp".to_string(), b"22.5".to_vec()));
        assert_eq!(recorded[1], ("telemetry/humidity".to_string(), b"60%".to_vec()));
    }

    // 4. Abruptly drop Publisher B -> triggers LWT on "status/pub-b"
    drop(pub_b);
    match read_mqtt_packet(&mut sub_a, &mut buf_a).await {
        MqttPacket::Publish { topic, payload, .. } => {
            assert_eq!(topic, "status/pub-b");
            assert_eq!(payload, b"offline");
        }
        other => panic!("expected LWT Publish, got {other:?}"),
    }

    // 5. Late subscriber receives retained message for "telemetry/humidity"
    let mut late_sub = TcpStream::connect(addr).await.unwrap();
    let mut buf_late = Vec::new();
    late_sub
        .write_all(
            &MqttPacket::Connect(ConnectPacket {
                protocol_name: "MQTT".to_string(),
                protocol_level: 4,
                clean_session: true,
                keep_alive: 30,
                client_id: "late-sub".to_string(),
                will: None,
                username: Some("device1".to_string()),
                password: Some(b"secret".to_vec()),
            })
            .encode(),
        )
        .await
        .unwrap();
    let _ = read_mqtt_packet(&mut late_sub, &mut buf_late).await; // CONNACK

    late_sub
        .write_all(
            &MqttPacket::Subscribe {
                packet_id: 9,
                topics: vec![("telemetry/humidity".to_string(), 1)],
            }
            .encode(),
        )
        .await
        .unwrap();
    let _ = read_mqtt_packet(&mut late_sub, &mut buf_late).await; // SUBACK

    match read_mqtt_packet(&mut late_sub, &mut buf_late).await {
        MqttPacket::Publish {
            topic,
            payload,
            retain,
            ..
        } => {
            assert_eq!(topic, "telemetry/humidity");
            assert_eq!(payload, b"60%");
            assert!(retain);
        }
        other => panic!("expected retained Publish, got {other:?}"),
    }
}

#[tokio::test]
async fn test_coap_router_udp() {
    let router = CoapRouter::new()
        .get("/sensors/:id", |req| async move {
            let id = req.param("id").unwrap_or("unknown").to_string();
            CoapResponse::text(format!("sensor:{id}"))
        })
        .post("/sensors/:id", |req| async move {
            let id = req.param("id").unwrap_or("unknown").to_string();
            let body = String::from_utf8_lossy(&req.payload);
            CoapResponse::created(format!("updated:{id}:{body}").into_bytes())
        });

    let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_sock.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = router.serve(server_sock).await;
    });

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut rx_buf = [0u8; 2048];

    // 1. CON GET /sensors/temp-42 -> ACK 2.05 Content
    let get_pkt = CoapPacket {
        msg_type: CoapType::Con,
        code: CoapCode::GET,
        message_id: 0x1234,
        token: vec![0xaa, 0xbb],
        options: vec![
            CoapOption {
                number: OPT_URI_PATH,
                value: b"sensors".to_vec(),
            },
            CoapOption {
                number: OPT_URI_PATH,
                value: b"temp-42".to_vec(),
            },
        ],
        payload: Vec::new(),
    };
    client.send_to(&get_pkt.encode(), server_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut rx_buf))
        .await
        .unwrap()
        .unwrap();
    let ack = CoapPacket::decode(&rx_buf[..n]).unwrap();
    assert_eq!(ack.msg_type, CoapType::Ack);
    assert_eq!(ack.code, CoapCode::CONTENT);
    assert_eq!(ack.message_id, 0x1234);
    assert_eq!(ack.token, vec![0xaa, 0xbb]);
    assert_eq!(ack.payload, b"sensor:temp-42");

    // 2. CON POST /sensors/temp-42 -> ACK 2.01 Created
    let post_pkt = CoapPacket {
        msg_type: CoapType::Con,
        code: CoapCode::POST,
        message_id: 0x1235,
        token: vec![0xcc],
        options: vec![
            CoapOption {
                number: OPT_URI_PATH,
                value: b"sensors".to_vec(),
            },
            CoapOption {
                number: OPT_URI_PATH,
                value: b"temp-42".to_vec(),
            },
        ],
        payload: b"25.0".to_vec(),
    };
    client.send_to(&post_pkt.encode(), server_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut rx_buf))
        .await
        .unwrap()
        .unwrap();
    let ack = CoapPacket::decode(&rx_buf[..n]).unwrap();
    assert_eq!(ack.msg_type, CoapType::Ack);
    assert_eq!(ack.code, CoapCode::CREATED);
    assert_eq!(ack.payload, b"updated:temp-42:25.0");

    // 3. CON GET /unknown -> ACK 4.04 Not Found
    let not_found_pkt = CoapPacket {
        msg_type: CoapType::Con,
        code: CoapCode::GET,
        message_id: 0x1236,
        token: vec![],
        options: vec![CoapOption {
            number: OPT_URI_PATH,
            value: b"unknown".to_vec(),
        }],
        payload: Vec::new(),
    };
    client
        .send_to(&not_found_pkt.encode(), server_addr)
        .await
        .unwrap();
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut rx_buf))
        .await
        .unwrap()
        .unwrap();
    let ack = CoapPacket::decode(&rx_buf[..n]).unwrap();
    assert_eq!(ack.msg_type, CoapType::Ack);
    assert_eq!(ack.code, CoapCode::NOT_FOUND);
}

#[tokio::test]
async fn test_shadow_store_and_ota_manifest() {
    let broker = Arc::new(MqttBroker::new());
    let mut rx = broker.subscribe_channel("$things/+/shadow/update/delta");

    let store = ShadowStore::new(Some(broker.clone()));

    store
        .update_reported("dev-01", json!({ "temp": 20, "led": "off" }))
        .await;
    let shadow = store
        .update_desired("dev-01", json!({ "temp": 20, "led": "on" }))
        .await;
    assert_eq!(shadow.version, 2);

    let delta = store.delta("dev-01").expect("expected delta");
    assert_eq!(delta, json!({ "led": "on" }));

    // Verify MQTT delta notification was published
    let msg = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(msg.topic, "$things/dev-01/shadow/update/delta");
    let published_delta: serde_json::Value = serde_json::from_slice(&msg.payload).unwrap();
    assert_eq!(published_delta, json!({ "led": "on" }));

    // Device reports desired state -> delta clears
    store
        .update_reported("dev-01", json!({ "led": "on" }))
        .await;
    assert_eq!(store.delta("dev-01"), None);
    assert!(store.get_shadow("dev-01").is_some());

    // OTA manifest helper check
    let manifest = ota_manifest("1.2.0", "/ota/firmware/app.bin", 4096, Some("abc123".into()));
    assert_eq!(manifest.version, "1.2.0");
    assert_eq!(manifest.size, 4096);
}
