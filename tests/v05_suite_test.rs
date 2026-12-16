use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt;
use kilatrs::auth::{
    base64url_encode, generate_pkce, jwt_auth, require_permission, require_role, sign_jwt_hs256,
    verify_jwt_hs256, verify_jwt_with_jwks, AuthError, Jwk, JwkSet, JwksCache, JwtClaims,
    JwtVerifyOptions, OAuth2Config, RefreshTokenManager,
};
use kilatrs::db::{
    DbError, Dialect, JoinKind, KilatDB, Migrator, Order, QueryBuilder, SqlStore, SqlValue,
};
use kilatrs::iot::{cbor, decode_frame, CoapPacket, MqttPacket};
use kilatrs::rooms::RoomHub;
use kilatrs::routing::get;
use kilatrs::storage::{LocalStorage, ObjectStorage, S3Config, S3Storage};
use kilatrs::{sha256, Ctx, Kilat, MemoryStore, Store};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn body_json(res: kilatrs::KilatResponse) -> Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

// ============================================================================
// 1. KilatDB Tests
// ============================================================================

#[test]
fn test_db_dialect_and_query_builder() {
    assert_eq!(Dialect::Sqlite.placeholder(1), "?");
    assert_eq!(Dialect::MySql.placeholder(2), "?");
    assert_eq!(Dialect::Postgres.placeholder(3), "$3");

    assert_eq!(Dialect::Postgres.quote_ident("users.id"), "\"users\".\"id\"");
    assert_eq!(Dialect::MySql.quote_ident("users.id"), "`users`.`id`");

    let select_qb = QueryBuilder::select(&["users.id", "posts.title"])
        .from("users")
        .join(JoinKind::Inner, "posts", "users.id", "posts.user_id")
        .where_eq("users.active", true)
        .cursor_after("users.id", 10)
        .order_by("users.id", Order::Asc)
        .limit(25);

    let (pg_sql, pg_params) = select_qb.build(Dialect::Postgres);
    assert_eq!(
        pg_sql,
        "SELECT \"users\".\"id\", \"posts\".\"title\" FROM \"users\" INNER JOIN \"posts\" ON \"users\".\"id\" = \"posts\".\"user_id\" WHERE \"users\".\"active\" = $1 AND \"users\".\"id\" > $2 ORDER BY \"users\".\"id\" ASC LIMIT 25"
    );
    assert_eq!(pg_params, vec![SqlValue::Bool(true), SqlValue::Int(10)]);

    let upsert_qb = QueryBuilder::upsert(
        "users",
        &[("id", SqlValue::Int(1)), ("name", SqlValue::Text("alice".into()))],
        &["id"],
    );
    let (pg_up, _) = upsert_qb.build(Dialect::Postgres);
    assert!(pg_up.contains("ON CONFLICT (\"id\") DO UPDATE SET \"name\" = excluded.\"name\""));

    let (my_up, _) = upsert_qb.build(Dialect::MySql);
    assert!(my_up.contains("ON DUPLICATE KEY UPDATE `name` = VALUES(`name`)"));

    let soft = QueryBuilder::soft_delete("users", "deleted_at").where_eq("id", 42);
    let (soft_sql, soft_params) = soft.build(Dialect::Sqlite);
    assert_eq!(
        soft_sql,
        "UPDATE \"users\" SET \"deleted_at\" = ? WHERE \"id\" = ?"
    );
    assert_eq!(soft_params.len(), 2);
}

#[tokio::test]
async fn test_db_tx_savepoint_migrator_sqlstore_and_slow_hook() {
    let slow_hits = Arc::new(AtomicUsize::new(0));
    let slow_hits_clone = slow_hits.clone();
    let db = KilatDB::in_memory(Dialect::Sqlite).with_slow_query_hook(
        Duration::from_nanos(0),
        Arc::new(move |_sql, _elapsed| {
            slow_hits_clone.fetch_add(1, Ordering::Relaxed);
        }),
    );

    db.ping().await.unwrap();
    let _ = db.query("SELECT 1", &[]).await.unwrap();
    assert!(slow_hits.load(Ordering::Relaxed) >= 1);

    // Create temp migration dir with 0001_users.up.sql & 0001_users.down.sql
    let mig_dir = std::env::temp_dir().join(format!(
        "kilatrs_mig_{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&mig_dir).unwrap();
    std::fs::write(
        mig_dir.join("0001_users.up.sql"),
        "CREATE TABLE users (id BIGINT PRIMARY KEY, name TEXT, role TEXT);",
    )
    .unwrap();
    std::fs::write(mig_dir.join("0001_users.down.sql"), "DROP TABLE users;").unwrap();

    let migrator = Migrator::from_dir(&mig_dir).unwrap();
    assert_eq!(migrator.up(&db).await.unwrap(), 1);
    assert_eq!(migrator.applied(&db).await.unwrap(), vec![1]);
    assert_eq!(migrator.up(&db).await.unwrap(), 0); // idempotent

    // Transaction commit
    db.tx(|tx_db| async move {
        let ins = QueryBuilder::insert(
            "users",
            &[
                ("id", SqlValue::Int(1)),
                ("name", SqlValue::Text("Alice".into())),
                ("role", SqlValue::Text("admin".into())),
            ],
        );
        tx_db.execute_builder(&ins).await?;
        Ok(())
    })
    .await
    .unwrap();

    // Transaction auto-rollback on Err
    let rollback_res: Result<(), DbError> = db
        .tx(|tx_db| async move {
            let ins = QueryBuilder::insert(
                "users",
                &[
                    ("id", SqlValue::Int(2)),
                    ("name", SqlValue::Text("Bob".into())),
                    ("role", SqlValue::Text("user".into())),
                ],
            );
            tx_db.execute_builder(&ins).await?;
            Err(DbError("forced failure".into()))
        })
        .await;
    assert!(rollback_res.is_err());

    let rows = db
        .query_builder(&QueryBuilder::select(&["id", "name"]).from("users"))
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get_str("name"), Some("Alice"));

    // Savepoint rollback inside a transaction
    db.tx(|tx_db| async move {
        let ins2 = QueryBuilder::insert(
            "users",
            &[
                ("id", SqlValue::Int(2)),
                ("name", SqlValue::Text("Bob".into())),
                ("role", SqlValue::Text("user".into())),
            ],
        );
        tx_db.execute_builder(&ins2).await?;

        let sp_err: Result<(), DbError> = tx_db
            .savepoint("sp1", |sp_db| async move {
                let ins3 = QueryBuilder::insert(
                    "users",
                    &[
                        ("id", SqlValue::Int(3)),
                        ("name", SqlValue::Text("Eve".into())),
                        ("role", SqlValue::Text("guest".into())),
                    ],
                );
                sp_db.execute_builder(&ins3).await?;
                Err(DbError("undo eve".into()))
            })
            .await;
        assert!(sp_err.is_err());
        Ok(())
    })
    .await
    .unwrap();

    let rows = db
        .query_builder(&QueryBuilder::select(&["id", "name"]).from("users").order_by("id", Order::Asc))
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].get_str("name"), Some("Bob"));

    // SqlStore implementing Store
    let sql_store = SqlStore::new(db.clone());
    sql_store.init().await.unwrap();
    sql_store.set("k1", b"v1".to_vec(), None).await.unwrap();
    assert_eq!(sql_store.get("k1").await.unwrap(), Some(b"v1".to_vec()));
    assert_eq!(sql_store.incr("counter", 5, None).await.unwrap(), 5);
    assert_eq!(sql_store.incr("counter", 3, None).await.unwrap(), 8);
    sql_store.delete("k1").await.unwrap();
    assert_eq!(sql_store.get("k1").await.unwrap(), None);

    // Migrator down
    assert_eq!(migrator.down(&db, 1).await.unwrap(), 1);
    assert!(migrator.applied(&db).await.unwrap().is_empty());

    let _ = std::fs::remove_dir_all(&mig_dir);
}

// ============================================================================
// 2. Auth & Identity Suite Tests
// ============================================================================

#[tokio::test]
async fn test_auth_pkce_oauth2_jwks_rbac_and_refresh_reuse() {
    // PKCE S256
    let pkce = generate_pkce();
    assert_eq!(pkce.method, "S256");
    let expected_challenge = base64url_encode(&sha256(pkce.code_verifier.as_bytes()));
    assert_eq!(pkce.code_challenge, expected_challenge);

    // OAuth2 Presets & auth_url
    let google = OAuth2Config::google("cid", "csec", "https://app.test/cb");
    let g_url = google.auth_url("st123", Some(&pkce));
    assert!(g_url.starts_with("https://accounts.google.com/o/oauth2/v2/auth?"));
    assert!(g_url.contains("code_challenge_method=S256"));
    assert!(g_url.contains("state=st123"));

    assert!(OAuth2Config::github("c", "s", "r").auth_endpoint.contains("github.com"));
    assert!(OAuth2Config::microsoft("common", "c", "s", "r")
        .auth_endpoint
        .contains("login.microsoftonline.com/common"));
    assert!(OAuth2Config::keycloak("https://sso.example.com", "prod", "c", "s", "r")
        .auth_endpoint
        .contains("/realms/prod/protocol/openid-connect/auth"));

    // JWKS Cache & JWT verification
    let store = Arc::new(MemoryStore::new());
    let jwks_cache = JwksCache::new(store.clone(), Duration::from_secs(60));
    let secret = b"super-secret-hs256-key";
    jwks_cache
        .put_jwks(
            "https://issuer.test",
            &JwkSet {
                keys: vec![Jwk {
                    kid: "k-2026".into(),
                    kty: "oct".into(),
                    alg: Some("HS256".into()),
                    use_: Some("sig".into()),
                    k: Some(base64url_encode(secret)),
                    n: None,
                    e: None,
                }],
            },
        )
        .await
        .unwrap();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let claims = JwtClaims {
        sub: "user-42".into(),
        iss: Some("https://issuer.test".into()),
        aud: Some("kilat-api".into()),
        exp: Some(now + 300),
        roles: vec!["admin".into()],
        permissions: vec!["users:write".into(), "users:read".into()],
        ..Default::default()
    };
    let token = sign_jwt_hs256(&claims, secret, Some("k-2026")).unwrap();
    let opts = JwtVerifyOptions {
        expected_iss: Some("https://issuer.test".into()),
        expected_aud: Some("kilat-api".into()),
        leeway_secs: 5,
    };
    let verified = verify_jwt_with_jwks(&token, "https://issuer.test", &jwks_cache, &opts)
        .await
        .unwrap();
    assert_eq!(verified.sub, "user-42");
    assert!(verify_jwt_hs256(&token, b"wrong-secret", &opts).is_err());

    // RBAC Middleware on Kilat router
    let app = Arc::new(
        Kilat::new()
            .use_middleware(jwt_auth(secret.to_vec(), opts.clone()))
            .use_middleware(require_role(["admin"]))
            .use_middleware(require_permission(["users:write"]))
            .route(
                "/admin/users",
                get(|_ctx: Ctx| async move { kilatrs::Json(json!({"ok": true})) }),
            ),
    );

    // 1. Missing token -> 401
    let res_unauth = app
        .oneshot(Method::GET, "/admin/users", HeaderMap::new(), None)
        .await;
    assert_eq!(res_unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. Valid token with wrong role -> 403
    let user_claims = JwtClaims {
        sub: "user-99".into(),
        iss: Some("https://issuer.test".into()),
        aud: Some("kilat-api".into()),
        exp: Some(now + 300),
        roles: vec!["viewer".into()],
        permissions: vec!["users:write".into()],
        ..Default::default()
    };
    let user_tok = sign_jwt_hs256(&user_claims, secret, None).unwrap();
    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {user_tok}")).unwrap(),
    );
    let res_forbid = app
        .oneshot(Method::GET, "/admin/users", hdrs, None)
        .await;
    assert_eq!(res_forbid.status(), StatusCode::FORBIDDEN);

    // 3. Valid admin token -> 200
    let mut admin_hdrs = HeaderMap::new();
    admin_hdrs.insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    let res_ok = app
        .oneshot(Method::GET, "/admin/users", admin_hdrs, None)
        .await;
    assert_eq!(res_ok.status(), StatusCode::OK);
    assert_eq!(body_json(res_ok).await, json!({"ok": true}));

    // RefreshTokenManager rotation + reuse detection
    let rtm = RefreshTokenManager::new(store, Duration::from_secs(3600));
    let pair1 = rtm.issue("user-42").await.unwrap();
    let pair2 = rtm.rotate(&pair1.token).await.unwrap();
    assert_eq!(pair2.family_id, pair1.family_id);
    assert_eq!(pair2.generation, 2);

    // Replay pair1 -> triggers TokenReused and revokes family
    let replay_err = rtm.rotate(&pair1.token).await.unwrap_err();
    assert_eq!(replay_err, AuthError::TokenReused);

    // Subsequent rotation of pair2 must also fail with TokenReused because family is revoked!
    let post_revocation = rtm.rotate(&pair2.token).await.unwrap_err();
    assert_eq!(post_revocation, AuthError::TokenReused);
}

// ============================================================================
// 3. Unified Object Storage Tests
// ============================================================================

#[tokio::test]
async fn test_local_and_s3_storage_sigv4() {
    // LocalStorage
    let root = std::env::temp_dir().join(format!(
        "kilatrs_store_{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let local = LocalStorage::new(&root);

    let meta = local
        .put("avatars/u1.txt", b"hello-kilat".to_vec(), Some("text/plain"))
        .await
        .unwrap();
    assert_eq!(meta.size, 11);
    assert_eq!(local.get("avatars/u1.txt").await.unwrap(), b"hello-kilat");
    assert_eq!(local.head("avatars/u1.txt").await.unwrap().size, 11);

    let url = local
        .presign_url("GET", "avatars/u1.txt", Duration::from_secs(60))
        .await
        .unwrap();
    assert!(url.contains("avatars/u1.txt?expires=") && url.contains("&sig="));

    // Path traversal blocked
    assert!(local.get("../etc/passwd").await.is_err());

    local.delete("avatars/u1.txt").await.unwrap();
    assert!(local.get("avatars/u1.txt").await.is_err());
    let _ = std::fs::remove_dir_all(&root);

    // S3Storage SigV4 signing & presign URL
    let s3_cfg = S3Config::new(
        "https://s3.us-east-1.amazonaws.com",
        "my-bucket",
        "us-east-1",
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    );
    let s3 = S3Storage::new(s3_cfg);
    let fixed_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let sig = s3
        .sign_request_at("PUT", "docs/readme.txt", b"data", &[], fixed_time)
        .unwrap();
    assert!(sig
        .authorization
        .starts_with("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20231114/us-east-1/s3/aws4_request"));
    assert_eq!(sig.x_amz_date, "20231114T221320Z");
    assert_eq!(sig.signature.len(), 64);

    let presigned = s3
        .presign_url_at("GET", "docs/readme.txt", Duration::from_secs(300), fixed_time)
        .unwrap();
    assert!(presigned.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
    assert!(presigned.contains("X-Amz-SignedHeaders=host"));
    assert!(presigned.contains("X-Amz-Signature="));

    // End-to-end S3Storage HTTP transport against local mock S3 server
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let objects: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    let objects_srv = objects.clone();

    let srv = tokio::spawn(async move {
        for _ in 0..4 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let objs = objects_srv.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let hdr_end = loop {
                    let n = sock.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
                let mut lines = head.lines();
                let first = lines.next().unwrap();
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap();
                let path = parts.next().unwrap().to_string();
                let content_len: usize = lines
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            v.trim().parse().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                while buf.len() < hdr_end + 4 + content_len {
                    let n = sock.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body = buf[hdr_end + 4..hdr_end + 4 + content_len].to_vec();

                let resp = match method {
                    "PUT" => {
                        objs.lock().unwrap().insert(path, body);
                        b"HTTP/1.1 200 OK\r\nETag: \"abc123\"\r\nContent-Length: 0\r\n\r\n"
                            .to_vec()
                    }
                    "GET" => {
                        if let Some(data) = objs.lock().unwrap().get(&path).cloned() {
                            let mut r = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                                data.len()
                            )
                            .into_bytes();
                            r.extend_from_slice(&data);
                            r
                        } else {
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec()
                        }
                    }
                    "HEAD" => {
                        if let Some(data) = objs.lock().unwrap().get(&path) {
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"abc123\"\r\n\r\n",
                                data.len()
                            )
                            .into_bytes()
                        } else {
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec()
                        }
                    }
                    "DELETE" => {
                        objs.lock().unwrap().remove(&path);
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".to_vec()
                    }
                    _ => b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n".to_vec(),
                };
                sock.write_all(&resp).await.unwrap();
                let _ = sock.shutdown().await;
            });
        }
    });

    let mock_s3 = S3Storage::new(S3Config::new(
        format!("http://{addr}"),
        "test-bucket",
        "us-east-1",
        "minioadmin",
        "minioadmin",
    ));
    let put_meta = mock_s3
        .put("hello.txt", b"s3-payload".to_vec(), Some("text/plain"))
        .await
        .unwrap();
    assert_eq!(put_meta.size, 10);
    assert_eq!(mock_s3.get("hello.txt").await.unwrap(), b"s3-payload");
    assert_eq!(mock_s3.head("hello.txt").await.unwrap().size, 10);
    mock_s3.delete("hello.txt").await.unwrap();
    let _ = srv.await;
}

// ============================================================================
// 4. WebSocket Rooms, Pub/Sub & Presence Tests
// ============================================================================

#[tokio::test]
async fn test_room_hub_pubsub_and_presence() {
    let hub = RoomHub::new();
    let mut sub_a = hub.join("lobby", "alice", json!({"role": "host"}));
    let mut sub_b = hub.join("lobby", "bob", json!({"role": "guest"}));

    let pres = hub.presence("lobby");
    assert_eq!(pres.len(), 2);
    assert_eq!(pres[0].client_id, "alice");
    assert_eq!(pres[1].client_id, "bob");

    // Broadcast from alice, excluding alice
    let delivered = hub.broadcast("lobby", b"hi bob".to_vec(), Some("alice"));
    assert_eq!(delivered, 1);

    let msg_b = sub_b.recv().await.unwrap();
    assert_eq!(msg_b.payload, b"hi bob");
    assert_eq!(msg_b.sender_id.as_deref(), Some("alice"));

    // Alice should not have received her own excluded broadcast
    assert!(tokio::time::timeout(Duration::from_millis(20), sub_a.recv())
        .await
        .is_err());

    assert!(hub.leave("lobby", "alice"));
    assert_eq!(hub.room_size("lobby"), 1);
    assert!(hub.leave("lobby", "bob"));
    assert_eq!(hub.room_size("lobby"), 0);
    assert!(hub.rooms().is_empty());
}

// ============================================================================
// 5. Security Hardening & Malformed-Packet Stress Tests (0 panics)
// ============================================================================

#[test]
fn test_malformed_packet_stress_zero_panics() {
    // Deterministic PRNG (xorshift64) for reproducible fuzz-style byte slices
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next_bytes = |len: usize| -> Vec<u8> {
        let mut v = Vec::with_capacity(len);
        for _ in 0..len {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            v.push((seed & 0xff) as u8);
        }
        v
    };

    // 1. CBOR adversarial inputs
    let cbor_cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x1b, 0xff],                         // truncated u64
        vec![0x5a, 0xff, 0xff, 0xff, 0xff, 0x01], // oversized byte string length
        vec![0x7a, 0x00, 0x01, 0x00, 0x00],       // oversized text string
        vec![0x9f],                               // indefinite array / reserved
        vec![0xbf],                               // indefinite map / reserved
        vec![0x1c],                               // reserved additional info 28
        vec![0x82, 0x01],                         // truncated 2-element array
        vec![0xa2, 0x01, 0x02, 0x03],             // truncated 2-pair map
        vec![0x62, 0xff, 0xfe],                   // invalid UTF-8 in text string
    ];
    for case in cbor_cases {
        let _ = cbor::decode(&case);
    }

    // 2. CoAP adversarial inputs
    let coap_cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x40],                                     // 1-byte truncated header
        vec![0x40, 0x01, 0x00],                         // 3-byte truncated header
        vec![0x49, 0x01, 0x00, 0x01],                   // invalid TKL=9 (>8)
        vec![0x44, 0x01, 0x00, 0x01, 0xaa, 0xbb],       // truncated 4-byte token
        vec![0x40, 0x01, 0x00, 0x01, 0xd0],             // extended option delta 13 truncated
        vec![0x40, 0x01, 0x00, 0x01, 0xe0, 0x00],       // extended option delta 14 truncated
        vec![0x40, 0x01, 0x00, 0x01, 0xf0],             // invalid option delta 15
        vec![0x40, 0x01, 0x00, 0x01, 0x0d, 0xff],       // extended option len truncated
        vec![0x40, 0x01, 0x00, 0x01, 0xff],             // payload marker with empty payload
    ];
    for case in coap_cases {
        let _ = CoapPacket::decode(&case);
    }

    // 3. MQTT adversarial inputs
    let mqtt_cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x10],                                         // truncated fixed header
        vec![0x10, 0xff, 0xff, 0xff, 0xff, 0x01],           // 5-byte oversized varint
        vec![0x00, 0x02, 0x00, 0x00],                       // invalid packet type 0
        vec![0xf0, 0x02, 0x00, 0x00],                       // invalid packet type 15
        vec![0x10, 0x04, 0x00, 0x04, b'M', b'Q'],           // truncated CONNECT
        vec![0x32, 0x02, 0x00, 0x10],                       // PUBLISH QoS1 truncated topic/pid
        vec![0x82, 0x03, 0x00, 0x01, 0x00],                 // SUBSCRIBE truncated filter
        vec![0x20, 0x01, 0x00],                             // CONNACK truncated
    ];
    for case in mqtt_cases {
        let _ = MqttPacket::decode(&case);
    }

    // 4. WebSocket frame (`mqtt_ws::decode_frame`) adversarial inputs
    let ws_cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x82],                                                     // 1-byte truncated
        vec![0x82, 0x7e, 0x01],                                         // truncated 16-bit len
        vec![0x82, 0x7f, 0x00, 0x00],                                   // truncated 64-bit len
        vec![0x82, 0x7f, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // huge 64-bit len
        vec![0x82, 0x85, 0x01, 0x02],                                   // truncated mask key
        vec![0x82, 0x85, 0x01, 0x02, 0x03, 0x04, 0xaa],                 // truncated masked payload
    ];
    for case in ws_cases {
        let _ = decode_frame(&case);
    }

    // 500 pseudo-random garbage slices across all 4 decoders
    for i in 0..500 {
        let len = (i % 64) + 1;
        let garbage = next_bytes(len);
        let _ = cbor::decode(&garbage);
        let _ = CoapPacket::decode(&garbage);
        let _ = MqttPacket::decode(&garbage);
        let _ = decode_frame(&garbage);
    }
}
